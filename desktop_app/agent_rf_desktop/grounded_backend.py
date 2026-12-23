"""Desktop-only fact selection with a bounded, separately audited Ollama request.

The provider selects catalogue IDs. It never writes a final claim or action reason.
This narrows the reporting language; it does not verify arbitrary model prose.
"""

from __future__ import annotations

import asyncio
import base64
import json
import math
from datetime import datetime, timezone
from pathlib import Path

import httpx

from agent_rf.backends import BackendError, OllamaBackend
from agent_rf.tools import EXTERNAL_TOOLS


POLICY_ID = "desktop_grounded_ollama_v1"
MAX_REPLY_BYTES = 32768
_STATIC_REVIEW_ID = "desktop:static_review"
_ATTACK_TECHNIQUES = ("T1547.001", "T1059.003")
_DRAFT_RULE_SCOPES = ("exact_sample", "static_pattern")
_INTENTS = ("inspect_evidence", "inspect_protection", "corroborate_findings", "report_findings")
_SYSTEM = (
    "Select one available tool using the supplied fixed response schema. "
    "Return exactly tool, sample_id, intent, fact_ids; never claims, reason, or extra fields. "
    "For an analyzer set fact_ids to [] and use an inspection intent. "
    "For finish use report_findings and select one to six unique current fact IDs, "
    "starting with every ID in mandatory_fact_ids in the given order. "
    "Only then add optional PE facts if space remains. These IDs select fixed measured findings; "
    "they cannot establish a malware verdict. Only choose tools in available_tools."
)
_STATIC_REVIEW_INSTRUCTION = (
    " The desktop static review summarizes local candidates, hypotheses, and drafts. "
    "Selecting it acknowledges the summary for review."
)
_REASONS = {
    "inspect_evidence": "Đọc bằng chứng bằng công cụ {tool}.",
    "inspect_protection": "Kiểm tra dấu hiệu bảo vệ bằng công cụ {tool}.",
    "corroborate_findings": "Bổ sung kiểm tra độc lập bằng công cụ {tool}.",
    "report_findings": "Báo cáo các phép đo đã chọn từ danh mục bằng chứng.",
}
_PE_MEASUREMENTS = {
    "so_section": "Bảng section của PE có {value} mục. Chỉ dựa vào số mục thì chưa thể kết luận về đóng gói.",
    "so_import": "Bảng import có {value} mục. Chưa biết chương trình thực sự gọi hàm nào khi chạy.",
    "so_export": "Bảng export ghi nhận {value} ký hiệu mà các chương trình khác có thể tham chiếu.",
    "api_anti": ("Có {value} mục import khớp nhóm API kiểm tra môi trường, bao gồm cả hàm đo thời gian. "
                 "Số đếm chưa xác nhận kỹ thuật chống phân tích."),
}
# The frozen engine withholds raw output and semantic fields for these tools
# during the loop. Later desktop enrichment is separate from Qwen's selections.
_TOOL_SCOPE = {
    "inspect_capabilities": (
        "capa đã phân tích tĩnh. Cần đối chiếu các luật khớp với đúng tệp trước khi gợi ý kỹ thuật ATT&CK. "
        "Kết quả tĩnh chưa xác nhận hành vi khi chạy."
    ),
    "extract_strings": (
        "FLOSS đã hoàn tất bước trích chuỗi. Nội dung được giữ cục bộ. "
        "Một chuỗi giống địa chỉ mạng chưa chứng minh tệp đã kết nối đến địa chỉ đó."
    ),
}


def _number(value):
    try:
        return type(value) in (int, float) and math.isfinite(value)
    except OverflowError:
        return False


def _count(value):
    return type(value) is int and 0 <= value <= 10**10


def _data(entry: dict, key: str):
    result = entry.get("result")
    return entry.get(key) if key in entry else result.get(key) if isinstance(result, dict) else None


def _references(entry: dict) -> list[str]:
    references = entry.get("evidence_ids")
    if (not isinstance(references, list) or not references
            or any(not isinstance(ref, str) or not 1 <= len(ref) <= 120
                   or ref.strip() != ref or not ref.isprintable() for ref in references)):
        raise ValueError("Successful observations require existing bounded evidence IDs")
    return list(dict.fromkeys(references))


def _static_records(value) -> list[dict]:
    if not isinstance(value, list) or any(not isinstance(row, dict) for row in value):
        raise ValueError("Expected desktop static review records")
    return value


def _summarize_static_review(evidence: dict) -> str:
    if (not isinstance(evidence, dict) or evidence.get("schema") != "agentrf_threat_evidence_v1"
            or evidence.get("status") not in ("ok", "limited")):
        raise ValueError("Expected a desktop static review result")
    indicators = _static_records(evidence.get("indicators"))
    hypotheses = _static_records(evidence.get("attack_hypotheses"))
    _static_records(evidence.get("evidence"))
    limitations = evidence.get("limitations")
    yara = evidence.get("yara")
    if (not isinstance(limitations, list) or any(not isinstance(item, str) for item in limitations)
            or not isinstance(yara, dict) or yara.get("status") != "draft"):
        raise ValueError("Expected desktop limits and a draft YARA result")
    rule_candidates = _static_records(yara.get("candidates"))
    if any(not isinstance(item.get("kind"), str) for item in indicators):
        raise ValueError("Expected typed indicators")
    digest = evidence.get("sample_sha256")
    fingerprints = [item for item in indicators if item["kind"] == "sha256"]
    if (not isinstance(digest, str) or len(digest) != 64
            or any(char not in "0123456789abcdef" for char in digest)
            or len(fingerprints) != 1 or fingerprints[0].get("value") != digest):
        raise ValueError("Expected one verified sample fingerprint")
    reported_techniques = set()
    for hypothesis in hypotheses:
        technique = hypothesis.get("technique_id")
        if not isinstance(technique, str) or hypothesis.get("status") != "static_hypothesis":
            raise ValueError("Expected a typed static hypothesis")
        _references(hypothesis)
        reported_techniques.add(technique)
    reported_scopes = set()
    for candidate in rule_candidates:
        scope = candidate.get("scope")
        if scope not in _DRAFT_RULE_SCOPES:
            raise ValueError("Expected a draft rule scope")
        _references(candidate)
        reported_scopes.add(scope)

    # Render only fixed labels, allowlisted literals, and aggregate counts.
    techniques = ", ".join(item for item in _ATTACK_TECHNIQUES if item in reported_techniques)
    scopes = ", ".join(item for item in _DRAFT_RULE_SCOPES if item in reported_scopes)
    label = "Rà soát tĩnh giới hạn" if evidence["status"] == "limited" else "Rà soát tĩnh"
    counts = {kind: sum(item["kind"] == kind for item in indicators) for kind in ("url", "ipv4", "registry_key")}
    return (
        f"{label} ghi nhận {len(indicators) - 1} ứng viên IOC chưa xác minh "
        f"({counts['url']} URL, {counts['ipv4']} IPv4, {counts['registry_key']} khóa Registry) "
        f"và 1 dấu vân tay SHA-256. Giả thuyết ATT&CK {techniques or 'chưa ghi nhận'}. "
        f"Có {len(rule_candidates)} luật YARA dự thảo ({scopes or 'chưa ghi nhận'})."
    )


def _catalogue(observations: list[dict], static_review: str | None = None, *, ember=False) -> list[dict]:
    facts = []

    def add(fact_id, text, refs, mandatory):
        if len(text) > 320 or not 1 <= len(refs) <= 6:
            raise ValueError("Catalogue finding exceeds the frozen core bounds")
        if any(item["fact_id"] == fact_id for item in facts):
            raise ValueError("Duplicate catalogue fact ID")
        facts.append({"fact_id": fact_id, "text": text, "evidence_ids": refs, "mandatory": mandatory})

    for entry in observations:
        if not isinstance(entry, dict):
            raise ValueError("Expected structured observations")
        tool = entry.get("tool")
        if entry.get("status") != "ok" or tool not in {*EXTERNAL_TOOLS, "predict_rf", "inspect_pe"}:
            continue
        refs = _references(entry)
        if tool == "predict_rf":
            prediction = _data(entry, "prediction")
            if (not isinstance(prediction, dict) or not _number(prediction.get("rf_score"))
                    or not 0 <= prediction["rf_score"] <= 1
                    or type(prediction.get("binary_prediction")) is not int
                    or prediction["binary_prediction"] not in (0, 1)):
                raise ValueError("RF observation has no valid structured class and score")
            group = ("nhóm nghi mã độc theo EMBER2024" if ember else "nhóm mô phỏng mã độc") if prediction["binary_prediction"] else "nhóm đối chứng"
            add("rf:" + refs[0],
                f"RF trả về Class {prediction['binary_prediction']}, rf_score={prediction['rf_score']}. "
                f"Mô hình xếp tệp vào {group} theo nhãn của bài thực nghiệm. "
                "Điểm RF chưa hiệu chuẩn và chưa xác lập nhãn mã độc thực tế.", refs[:1], True)
        elif tool == "inspect_packing":
            summary = _data(entry, "summary")
            if (not isinstance(summary, dict) or not _count(summary.get("packer_hits"))
                    or not _count(summary.get("protector_hits"))
                    or not _count(summary.get("unknown_hits", 0))
                    or type(summary.get("scan_inconclusive", False)) is not bool):
                raise ValueError("Packing observation has no valid structured counts")
            unknown = summary.get("unknown_hits", 0)
            inconclusive = summary.get("scan_inconclusive", False) or unknown > 0
            coverage = "kết quả chưa đầy đủ" if inconclusive else "độ đầy đủ chưa xác lập"
            implication = (
                "Có dấu hiệu đóng gói hoặc bảo vệ. Dấu hiệu này có thể làm giảm khả năng đọc mã tĩnh "
                "và cũng xuất hiện ở phần mềm hợp lệ."
                if summary["packer_hits"] or summary["protector_hits"] else
                "DiE chưa nhận diện được bộ đóng gói hoặc bảo vệ. Các số đếm này chưa loại trừ khả năng che giấu mã."
            )
            add("packing:" + refs[0],
                f"DiE báo packer={summary['packer_hits']}, protector={summary['protector_hits']}, "
                f"unknown={unknown} ({coverage}). {implication}", refs[:1], True)
        elif tool == "test_yara":
            summary = _data(entry, "summary")
            if not isinstance(summary, dict) or not _count(summary.get("matched_rules")):
                raise ValueError("YARA observation has no valid configured-rule count")
            add(tool + ":" + refs[0],
                f"YARA báo {summary['matched_rules']} luật khớp trong bộ luật đã cấu hình. "
                "Phép quét này chưa kiểm định các luật dự thảo do ứng dụng tạo cho tệp.", refs[:1], True)
        elif tool in _TOOL_SCOPE:
            add(tool + ":" + refs[0], _TOOL_SCOPE[tool], refs[:1], True)
        else:
            features = _data(entry, "features")
            if not isinstance(features, dict):
                continue
            # Numeric measurements only. Absence, entropy and anti-analysis semantics
            # cannot be inferred from these optional facts.
            for key, template in _PE_MEASUREMENTS.items():
                value = features.get(key)
                reference = next((ref for ref in refs if ref.endswith(":" + key)), None)
                if reference is not None and _number(value) and 0 <= value <= 10**10 and int(value) == value:
                    add("pe:" + reference, template.format(value=int(value)), [reference], False)
    if static_review is not None:
        facts.append({"fact_id": _STATIC_REVIEW_ID, "text": static_review, "evidence_ids": [], "mandatory": True})
    mandatory = [fact for fact in facts if fact["mandatory"]]
    if not any(fact["fact_id"].startswith("rf:") for fact in mandatory):
        raise ValueError("The mandatory RF observation is unavailable")
    if len(mandatory) > 6:
        raise ValueError("Mandatory evidence exceeds the six-finding bound")
    # Small models may copy the first six entries verbatim. Keep the complete
    # required set within that window, including the desktop review. Selection
    # still has to come from the model and passes the same strict validation.
    return sorted(facts, key=lambda fact: not fact["mandatory"])


def _schema(names: list[str], sample_id: str, facts: list[dict]) -> dict:
    properties = {
        "tool": {"type": "string", "enum": names},
        "sample_id": {"type": "string", "enum": [sample_id]},
        "intent": {"type": "string", "enum": list(_INTENTS)},
        "fact_ids": {"type": "array", "maxItems": 6 if "finish" in names else 0,
                     "uniqueItems": True, "items": {"type": "string", "enum": [f["fact_id"] for f in facts]}},
    }
    # With every available analyzer already attempted, a finish is the only
    # legal action. Keep the same wire format, and still verify the selected
    # IDs, unique membership, intent and sample in _selection.
    if names == ["finish"]:
        properties["intent"]["enum"] = ["report_findings"]
        properties["fact_ids"]["minItems"] = sum(f["mandatory"] for f in facts)
    return {"type": "object", "properties": properties, "required": list(properties), "additionalProperties": False}


def _strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("Duplicate JSON key")
            result[key] = value
        return result
    def finite_float(value):
        parsed = float(value)
        if not math.isfinite(parsed):
            raise ValueError("Nonfinite JSON number")
        return parsed
    return json.loads(raw, object_pairs_hook=pairs, parse_float=finite_float,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Nonfinite JSON number")))


class GroundedOllamaBackend:
    """Validate selections locally, preserving bounded provider bytes even on failure."""

    name = POLICY_ID
    requires_external_review = True

    def __init__(self, url: str, model: str, *, timeout: float = 120, audit_path: Path):
        # The frozen backend is used only for its existing origin/parameter checks.
        validator = OllamaBackend(url, model, mode="schema", timeout=timeout, cpu_only=True)
        self.endpoint, self.model, self.timeout = validator.endpoint, validator.model, validator.timeout
        self.audit_path = Path(audit_path)
        self._available_external_tools = tuple(EXTERNAL_TOOLS)
        self._static_review_configured = False
        self._static_review_summary = None
        self._static_review_acknowledged = False

    def set_static_review(self, evidence: dict) -> None:
        """Retain a safe summary of verified desktop enrichment for the next analysis."""
        self._static_review_configured = True
        self._static_review_acknowledged = False
        try:
            self._static_review_summary = _summarize_static_review(evidence)
        except ValueError:
            # Reject malformed enrichment through the action audit before sending any request.
            self._static_review_summary = None

    @property
    def static_review_acknowledged(self) -> bool:
        """Whether an audited provider finish selected the desktop summary for review."""
        return self._static_review_acknowledged

    def set_available_tools(self, names: list[str]) -> None:
        if (not isinstance(names, list) or any(not isinstance(name, str) or name not in EXTERNAL_TOOLS for name in names)
                or len(names) != len(set(names))):
            raise ValueError("Set available external tools to unique configured tool names")
        self._available_external_tools = tuple(names)

    def _available(self, observations: list[dict]) -> tuple[list[str], list[str]]:
        attempted = list(dict.fromkeys(entry.get("tool") for entry in observations
                                      if entry.get("source") == "agent" and entry.get("tool") in EXTERNAL_TOOLS))
        inventory = self._available_external_tools
        available = [name for name in inventory if name not in attempted]
        can_finish = bool(attempted) and ("inspect_packing" not in inventory or "inspect_packing" in attempted)
        positive = any(entry.get("tool") == "inspect_packing" and entry.get("status") == "ok"
                       and isinstance(_data(entry, "summary"), dict)
                       and any(_count(_data(entry, "summary").get(key)) and _data(entry, "summary")[key] > 0
                               for key in ("packer_hits", "protector_hits")) for entry in observations)
        other = [name for name in inventory if name != "inspect_packing"]
        if positive and other and not any(name in attempted for name in other):
            can_finish = False
        if can_finish:
            available.append("finish")
        return available, attempted

    def _selection(self, wire, sample_id, available, facts):
        if not isinstance(wire, dict) or set(wire) != {"tool", "sample_id", "intent", "fact_ids"}:
            raise BackendError("Grounded reply must contain exactly tool, sample_id, intent, and fact_ids")
        tool, intent = wire["tool"], wire["intent"]
        if not isinstance(tool, str) or tool not in available:
            raise BackendError("Grounded reply selected a tool unavailable for this step")
        if wire["sample_id"] != sample_id:
            raise BackendError("Grounded reply does not match the current sample ID")
        if intent not in _INTENTS:
            raise BackendError("Grounded reply selected an unknown intent")
        ids = wire["fact_ids"]
        if not isinstance(ids, list) or len(ids) > 6 or any(not isinstance(item, str) for item in ids):
            raise BackendError("Grounded reply must provide an array of at most six fact ID strings")
        selected = set(ids)
        if len(ids) != len(selected):
            raise BackendError("Grounded reply repeated a fact ID")
        by_id = {fact["fact_id"]: fact for fact in facts}
        if not selected <= by_id.keys():
            raise BackendError("Grounded reply selected a fact ID outside the current catalogue")

        arguments = {"sample_id": sample_id}
        rendered = []
        adjustment = {}
        if tool == "finish":
            mandatory = {fact["fact_id"] for fact in facts if fact["mandatory"]}
            if intent != "report_findings":
                raise BackendError("Grounded finish requires the report_findings intent")
            if not ids or not mandatory <= selected:
                raise BackendError("Grounded finish must select every mandatory fact ID")
            rendered = [{"text": by_id[item]["text"], "evidence_ids": list(by_id[item]["evidence_ids"])}
                        for item in ids if item != _STATIC_REVIEW_ID]
            arguments["claims"] = rendered
        elif ids or intent == "report_findings":
            adjustment["ignored_fact_ids"] = list(ids)
            if intent == "report_findings":
                adjustment["ignored_report_intent"] = True
                intent = "inspect_evidence"
        action = {"tool": tool, "arguments": arguments, "reason": _REASONS[intent].format(tool=tool)}
        return action, rendered, adjustment

    def _receive(self, payload, metadata, raw):
        """Cancel and close the single HTTP stream at the total response deadline.

        The desktop calls this synchronous interface from its analysis worker.
        The async context finishes cleanup before control returns to the audit
        writer; no background request can mutate the retained response later.
        """
        async def read():
            async with httpx.AsyncClient(timeout=self.timeout, trust_env=False) as client:
                async with client.stream("POST", self.endpoint, json=payload,
                                         headers={"Accept-Encoding": "identity"}) as response:
                    metadata["http_status"] = response.status_code
                    metadata["headers"] = {key: value[:256] for key in ("content-type", "content-length", "content-encoding")
                                           if (value := response.headers.get(key)) is not None}
                    async for chunk in response.aiter_raw():
                        remaining = MAX_REPLY_BYTES - len(raw)
                        raw.extend(chunk[:remaining])
                        if len(chunk) > remaining:
                            metadata["truncated"] = True
                            raise BackendError("Ollama response exceeded the size limit")
                    metadata["complete"] = True
                    if not 200 <= response.status_code < 300:
                        raise BackendError(f"Ollama returned HTTP {response.status_code}")

        async def bounded():
            await asyncio.wait_for(read(), timeout=self.timeout)

        # Avoid creating an unawaited coroutine if this synchronous API is
        # accidentally called directly from another running event loop.
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            raise BackendError("The synchronous grounded backend requires an analysis worker thread")
        try:
            asyncio.run(bounded())
        except TimeoutError as error:
            raise BackendError("Ollama exceeded the response deadline") from error

    def next_action(self, sample_id: str, observations: list[dict]) -> dict:
        self._static_review_acknowledged = False
        audit = {"schema": "desktop_grounded_action_v1", "policy_id": POLICY_ID,
                 "created_utc": datetime.now(timezone.utc).isoformat(), "request": None,
                 "response": {"raw_base64": "", "complete": False, "truncated": False,
                              "http_status": None, "headers": {}},
                 "proposed_selection": None, "validation": {"status": "rejected"}, "rendered_findings": []}
        if self._static_review_configured:
            audit["selected_desktop_fact_ids"] = []
        raw = bytearray()
        try:
            if not isinstance(sample_id, str) or not 1 <= len(sample_id) <= 120 or not sample_id.isprintable():
                raise ValueError("Expected an opaque bounded sample ID")
            if not isinstance(observations, list) or len(observations) > 14:
                raise ValueError("Expected bounded structured observations")
            if self._static_review_configured and self._static_review_summary is None:
                raise BackendError("Malformed desktop static review result")
            facts = _catalogue(observations, self._static_review_summary, ember=getattr(self, "ember21", False))
            available, attempted = self._available(observations)
            schema = _schema(available, sample_id, facts)
            context = {"sample_id": sample_id, "available_tools": available, "attempted_tools": attempted,
                       "fact_catalogue": facts, "mandatory_fact_ids": [f["fact_id"] for f in facts if f["mandatory"]],
                       "observations": [{"tool": entry.get("tool"), "status": entry.get("status")}
                                        for entry in observations], "response_schema": schema}
            system = _SYSTEM + _STATIC_REVIEW_INSTRUCTION if self._static_review_configured else _SYSTEM
            payload = {"model": self.model, "stream": False,
                       "options": {"num_predict": 512, "num_ctx": 4096, "temperature": 0, "num_gpu": 0},
                       "format": schema, "messages": [{"role": "system", "content": system},
                                                       {"role": "user", "content": json.dumps(context, ensure_ascii=False)}]}
            audit["request"] = {"method": "POST", "url": self.endpoint, "payload": payload}
            self._receive(payload, audit["response"], raw)
            message = _strict_json(bytes(raw))["message"]
            if not isinstance(message, dict) or "tool_calls" in message or not isinstance(message.get("content"), str):
                raise ValueError("Expected one schema response in message.content")
            wire = _strict_json(message["content"])
            audit["proposed_selection"] = wire
            action, findings, adjustment = self._selection(wire, sample_id, available, facts)
            audit["rendered_findings"] = findings
            if adjustment:
                audit["analyzer_adjustment"] = adjustment
            if wire["tool"] == "finish" and _STATIC_REVIEW_ID in wire["fact_ids"]:
                audit["selected_desktop_fact_ids"] = [_STATIC_REVIEW_ID]
            audit["validation"] = {"status": "accepted"}
        except (BackendError, httpx.HTTPError, OSError, KeyError, IndexError, TypeError, ValueError, RecursionError) as error:
            message = str(error)[:240] if isinstance(error, BackendError) else f"Invalid grounded action ({type(error).__name__})"
            audit["validation"] = {"status": "rejected", "error": message, "error_type": type(error).__name__}
            raise BackendError(message) from error
        finally:
            audit["response"]["raw_base64"] = base64.b64encode(raw).decode("ascii")
            try:
                self.audit_path.parent.mkdir(parents=True, exist_ok=True)
                with self.audit_path.open("a", encoding="utf-8", newline="\n") as stream:
                    stream.write(json.dumps(audit, ensure_ascii=True, allow_nan=False) + "\n")
            except (OSError, ValueError, TypeError) as error:
                raise BackendError("Could not retain the grounded provider audit") from error
        self._static_review_acknowledged = bool(audit.get("selected_desktop_fact_ids"))
        return action
