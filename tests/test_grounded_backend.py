"""Grounded desktop inference uses harmless structured facts and fake local HTTP."""

import importlib
import json
import sys
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from time import monotonic, sleep

import pytest

from agent_rf.backends import BackendError
from test_backends import local_chat


ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "desktop_app"))
SAMPLE = "s-grounded-fixture"
RF = {"id": "o2", "tool": "predict_rf", "source": "baseline", "status": "ok",
      "evidence_ids": ["o2"], "prediction": {"rf_score": 0.115, "binary_prediction": 0}}
PACKING = {"id": "o3", "tool": "inspect_packing", "source": "agent", "status": "ok",
           "evidence_ids": ["o3:packing"], "summary": {"packer_hits": 0, "protector_hits": 1}}
STRINGS = {"id": "o4", "tool": "extract_strings", "source": "agent", "status": "ok",
           "evidence_ids": ["o4"], "output_retained_locally": True}


def module():
    assert (ROOT / "desktop_app/agent_rf_desktop/grounded_backend.py").is_file(), "grounded backend is missing"
    return importlib.import_module("agent_rf_desktop.grounded_backend")


def backend(chat, tmp_path, inventory=None):
    value = module().GroundedOllamaBackend(chat[0], "local-test", timeout=2,
                                          audit_path=tmp_path / "grounded_actions.jsonl")
    value.set_available_tools(["inspect_packing", "extract_strings"] if inventory is None else inventory)
    return value


def enqueue(chat, **changes):
    wire = {"tool": "finish", "sample_id": SAMPLE, "intent": "report_findings",
            "fact_ids": ["rf:o2", "packing:o3:packing", "extract_strings:o4"], **changes}
    raw = json.dumps({"message": {"content": json.dumps(wire)}}).encode()
    chat[1].append(raw)
    return raw


@pytest.fixture
def static_review():
    return {
        "schema": "agentrf_threat_evidence_v1",
        "status": "ok",
        "sample_sha256": "e" * 64,
        "indicators": [
            {"id": "ioc-url-private", "kind": "url", "value": "https://private-marker.invalid/a",
             "source": "private-tool-output", "offset": 54321},
            {"id": "ioc-path-private", "kind": "registry_key", "value": r"HKCU\Software\private-path-marker",
             "source": "private-tool-output", "offset": 54322},
            {"id": "ioc-hash-private", "kind": "sha256", "value": "e" * 64,
             "source": "verified_sample", "offset": 0},
        ],
        "attack_hypotheses": [
            {"id": f"hypothesis-{index}", "technique_id": technique_id, "name": "private-technique-name",
             "source_url": "https://private-source.invalid", "status": "static_hypothesis",
             "evidence_ids": ["static-evidence-private"], "reason": "private-mapping-reason"}
            for index, technique_id in enumerate(("T1547.001", "T1059.003", "T9999.999"), start=1)
        ],
        "evidence": [{"id": "static-evidence-private", "source": "untrusted-local-text"}],
        "yara": {
            "status": "draft",
            "source": "rule private_rule_text { condition: false }",
            "candidates": [
                {"id": f"rule-{scope}", "scope": scope, "evidence_ids": ["static-evidence-private"],
                 "reason": "private-rule-reason"}
                for scope in ("exact_sample", "static_pattern")
            ],
        },
        "limitations": ["private-limitation"],
    }


def test_static_review_sends_only_program_generated_summary(local_chat, tmp_path, static_review):
    value = backend(local_chat, tmp_path)
    value.set_static_review(static_review)
    enqueue(local_chat, tool="inspect_packing", intent="inspect_protection", fact_ids=[])
    measured = {**RF, "filename": "local-sample-name.exe", "output": "private-tool-output"}

    action = value.next_action(SAMPLE, [measured])

    assert action["tool"] == "inspect_packing"
    assert not value.static_review_acknowledged
    payload = local_chat[2][0][1]
    raw = json.dumps(payload)
    for private in ("private-", "local-sample-name.exe", "untrusted-local-text", "private_rule_text",
                    "54321", "54322", static_review["sample_sha256"], "T9999.999"):
        assert private not in raw
    context = json.loads(payload["messages"][1]["content"])
    assert context["mandatory_fact_ids"] == ["rf:o2", "desktop:static_review"]
    assert "desktop:static_review" in payload["format"]["properties"]["fact_ids"]["items"]["enum"]
    fact = next(item for item in context["fact_catalogue"] if item["fact_id"] == "desktop:static_review")
    assert fact["evidence_ids"] == []
    assert "2 ứng viên IOC" in fact["text"]
    assert "1 dấu vân tay SHA-256" in fact["text"]
    assert "1 URL, 0 IPv4, 1 khóa Registry" in fact["text"]
    assert "2 luật YARA dự thảo" in fact["text"]
    assert all(term in fact["text"] for term in ("T1547.001", "T1059.003", "exact_sample", "static_pattern"))


def test_static_review_acknowledgement_is_audited_outside_core_claims(local_chat, tmp_path, static_review):
    value = backend(local_chat, tmp_path)
    value.set_static_review(static_review)
    enqueue(local_chat, fact_ids=["rf:o2", "desktop:static_review", "packing:o3:packing", "extract_strings:o4"])

    action = value.next_action(SAMPLE, [RF, PACKING, STRINGS])

    audit = json.loads(value.audit_path.read_text(encoding="utf-8"))
    assert audit["validation"]["status"] == "accepted"
    assert audit["selected_desktop_fact_ids"] == ["desktop:static_review"]
    assert audit["rendered_findings"] == action["arguments"]["claims"]
    assert [claim["evidence_ids"] for claim in audit["rendered_findings"]] == [["o2"], ["o3:packing"], ["o4"]]
    assert value.static_review_acknowledged
    value.set_static_review(static_review)
    assert not value.static_review_acknowledged


def test_static_review_counts_towards_existing_six_fact_limit(local_chat, tmp_path, static_review):
    value = backend(local_chat, tmp_path, ["inspect_packing", "extract_strings", "inspect_capabilities", "test_yara"])
    value.set_static_review(static_review)
    pe = {"tool": "inspect_pe", "status": "ok", "source": "baseline", "evidence_ids": ["o1:api_anti"],
          "features": {"api_anti": 0}}
    capabilities = {"tool": "inspect_capabilities", "status": "ok", "source": "agent", "evidence_ids": ["o5"]}
    yara = {"tool": "test_yara", "status": "ok", "source": "agent", "evidence_ids": ["o6"],
            "summary": {"matched_rules": 0}}
    observations = [pe, RF, PACKING, STRINGS, capabilities, yara]
    mandatory = ["rf:o2", "packing:o3:packing", "extract_strings:o4", "inspect_capabilities:o5",
                 "test_yara:o6", "desktop:static_review"]
    enqueue(local_chat, fact_ids=mandatory + ["pe:o1:api_anti"])
    enqueue(local_chat, fact_ids=mandatory)

    with pytest.raises(BackendError):
        value.next_action(SAMPLE, observations)
    assert not value.static_review_acknowledged
    action = value.next_action(SAMPLE, observations)
    assert value.static_review_acknowledged
    assert len(action["arguments"]["claims"]) == 5
    payload = local_chat[2][1][1]
    ids = payload["format"]["properties"]["fact_ids"]
    context = json.loads(payload["messages"][1]["content"])
    assert ids["maxItems"] == 6
    assert ids["minItems"] == 6
    assert payload["format"]["properties"]["intent"]["enum"] == ["report_findings"]
    # Reproduce the 3B model selecting the first six offered items. Required
    # RF, tool and desktop facts must fit before any optional PE measurements.
    assert ids["items"]["enum"][:6] == mandatory
    assert [f["fact_id"] for f in context["fact_catalogue"][:6]] == mandatory
    assert ids["items"]["enum"][6:] == ["pe:o1:api_anti"]


@pytest.mark.parametrize("extra_ids", [[], ["desktop:unknown"], [None], {"desktop:static_review": True}])
def test_static_review_finish_requires_explicit_valid_selection(local_chat, tmp_path, static_review, extra_ids):
    value = backend(local_chat, tmp_path)
    value.set_static_review(static_review)
    base_ids = ["rf:o2", "packing:o3:packing", "extract_strings:o4"]
    enqueue(local_chat, fact_ids=base_ids + extra_ids if isinstance(extra_ids, list) else extra_ids)

    with pytest.raises(BackendError):
        value.next_action(SAMPLE, [RF, PACKING, STRINGS])

    audit = json.loads(value.audit_path.read_text(encoding="utf-8"))
    assert audit["validation"]["status"] == "rejected"
    assert audit["selected_desktop_fact_ids"] == []
    assert not value.static_review_acknowledged


@pytest.mark.parametrize("field, malformed", [
    ("indicators", "url"), ("indicators", [None]), ("attack_hypotheses", {}),
    ("attack_hypotheses", [{"technique_id": ["T1547.001"]}]), ("evidence", ["unknown"]),
    ("attack_hypotheses", [{"technique_id": "T1547.001", "status": "static_hypothesis", "evidence_ids": ["ok", False]}]),
    ("yara", {"status": "draft", "candidates": [None]}), ("limitations", [False]),
])
def test_malformed_static_review_is_audited_without_provider_call(local_chat, tmp_path, static_review, field, malformed):
    value = backend(local_chat, tmp_path)
    value.set_static_review({**static_review, field: malformed})

    with pytest.raises(BackendError):
        value.next_action(SAMPLE, [RF, PACKING, STRINGS])

    audit = json.loads(value.audit_path.read_text(encoding="utf-8"))
    assert audit["validation"]["status"] == "rejected"
    assert audit["request"] is None
    assert not value.static_review_acknowledged
    assert not local_chat[2]


def test_static_review_is_not_acknowledged_when_audit_cannot_be_retained(local_chat, tmp_path, static_review):
    value = backend(local_chat, tmp_path)
    value.set_static_review(static_review)
    value.audit_path.mkdir()
    enqueue(local_chat, fact_ids=["rf:o2", "packing:o3:packing", "extract_strings:o4", "desktop:static_review"])

    with pytest.raises(BackendError, match="Could not retain the grounded provider audit"):
        value.next_action(SAMPLE, [RF, PACKING, STRINGS])

    assert not value.static_review_acknowledged


def test_protector_regression_renders_all_measurements_without_safety_denial(local_chat, tmp_path):
    value = backend(local_chat, tmp_path)
    enqueue(local_chat)

    action = value.next_action(SAMPLE, [RF, PACKING, STRINGS])

    assert action["tool"] == "finish"
    claims = action["arguments"]["claims"]
    assert len(claims) == 3
    assert claims[0]["evidence_ids"] == ["o2"]
    assert "0.115" in claims[0]["text"] and "0" in claims[0]["text"]
    assert "packer=0" in claims[1]["text"] and "protector=1" in claims[1]["text"]
    assert "nhóm đối chứng" in claims[0]["text"] and "chưa hiệu chuẩn" in claims[0]["text"]
    assert "cũng xuất hiện ở phần mềm hợp lệ" in claims[1]["text"]
    assert "FLOSS" in claims[2]["text"] and "chưa chứng minh" in claims[2]["text"]
    assert all(len(c["text"]) <= 320 for c in claims)
    text = " ".join(c["text"].casefold() for c in claims)
    assert not any(denial in text for denial in ("safe", "no malware", "no obfuscation", "an toàn", "sạch"))
    assert len(local_chat[2]) == 1
    assert not value.static_review_acknowledged
    audit = json.loads(value.audit_path.read_text(encoding="utf-8"))
    assert "selected_desktop_fact_ids" not in audit
    assert "desktop:static_review" not in json.dumps(audit["request"])


def test_vietnamese_measurements_explain_only_selected_counts(local_chat, tmp_path):
    value = backend(local_chat, tmp_path, ["inspect_packing"])
    counts = {"so_section": 3.0, "so_import": 1, "so_export": 0, "api_anti": 2}
    pe = {"id": "o1", "tool": "inspect_pe", "source": "baseline", "status": "ok",
          "features": counts, "evidence_ids": [f"o1:{key}" for key in counts]}
    rf = {**RF, "prediction": {"binary_prediction": 1, "rf_score": 0.85}}
    packing = {**PACKING, "summary": {"packer_hits": 0, "protector_hits": 0, "unknown_hits": 1}}
    enqueue(local_chat, fact_ids=["rf:o2", "packing:o3:packing", *[f"pe:o1:{key}" for key in counts]])

    claims = value.next_action(SAMPLE, [pe, rf, packing])["arguments"]["claims"]

    assert "nhóm mô phỏng mã độc" in claims[0]["text"] and "0.85" in claims[0]["text"]
    assert "kết quả chưa đầy đủ" in claims[1]["text"] and "chưa loại trừ" in claims[1]["text"]
    assert [item["evidence_ids"] for item in claims[2:]] == [[f"o1:{key}"] for key in counts]
    for claim, fragment in zip(claims[2:], ("3 mục", "1 mục", "0 ký hiệu", "2 mục import"), strict=True):
        assert fragment in claim["text"] and len(claim["text"]) <= 320
    assert "chưa xác nhận" in claims[-1]["text"]
    audit = json.loads(value.audit_path.read_text(encoding="utf-8"))
    assert audit["rendered_findings"] == claims
    assert audit["request"]["payload"]["format"]["properties"]["fact_ids"]["minItems"] == 2


def test_unverified_capa_and_floss_details_stay_outside_model_and_claims(local_chat, tmp_path, static_review):
    value = backend(local_chat, tmp_path, ["inspect_packing", "extract_strings", "inspect_capabilities"])
    value.set_static_review(static_review)
    raw = "private-provider-output T9999.999 C:/secret/file.exe"
    fake = {"summary": {"matched_rule_count": 51, "technique_id": "T9999.999"},
            "result": {"output": raw, "stderr": raw}, "filename": "secret.exe"}
    capa = {**STRINGS, **fake, "id": "o5", "tool": "inspect_capabilities", "evidence_ids": ["o5"]}
    enqueue(local_chat, fact_ids=["rf:o2", "packing:o3:packing", "extract_strings:o4",
                                  "inspect_capabilities:o5", "desktop:static_review"])

    claims = value.next_action(SAMPLE, [RF, PACKING, {**STRINGS, **fake}, capa])["arguments"]["claims"]

    assert claims[-1]["evidence_ids"] == ["o5"]
    assert "capa" in claims[-1]["text"] and "chưa xác nhận hành vi" in claims[-1]["text"]
    assert "FLOSS" in claims[-2]["text"] and "được giữ cục bộ" in claims[-2]["text"]
    assert value.static_review_acknowledged
    sent = json.dumps([local_chat[2][0][1], claims])
    assert all(token not in sent for token in ("T9999.999", "private-provider-output", "secret",
                                                "matched_rule_count", static_review["sample_sha256"]))


def test_free_text_provider_claims_are_rejected_and_retained(local_chat, tmp_path):
    value = backend(local_chat, tmp_path)
    raw = enqueue(local_chat, claims=[{"text": "safe", "evidence_ids": ["o2"]}])

    with pytest.raises(BackendError):
        value.next_action(SAMPLE, [RF, PACKING, STRINGS])

    audit = json.loads((tmp_path / "grounded_actions.jsonl").read_text(encoding="utf-8"))
    assert audit["validation"]["status"] == "rejected"
    import base64
    assert base64.b64decode(audit["response"]["raw_base64"]) == raw
    assert len(local_chat[2]) == 1


@pytest.mark.parametrize("changes", [
    {"fact_ids": ["rf:o2"]},
    {"fact_ids": ["rf:o2", "packing:o3:packing", "unknown"]},
    {"fact_ids": ["rf:o2", "packing:o3:packing", "extract_strings:o4", "rf:o2"]},
    {"sample_id": "wrong"}, {"intent": "safe"}, {"intent": "inspect_evidence"},
    {"fact_ids": []}, {"fact_ids": "rf:o2"}, {"reason": "safe"},
])
def test_invalid_or_incomplete_selection_is_rejected_without_retry(local_chat, tmp_path, changes):
    value = backend(local_chat, tmp_path)
    enqueue(local_chat, **changes)
    with pytest.raises(BackendError):
        value.next_action(SAMPLE, [RF, PACKING, STRINGS])
    assert len(local_chat[2]) == 1
    audit = json.loads((tmp_path / "grounded_actions.jsonl").read_text(encoding="utf-8"))
    assert audit["validation"]["status"] == "rejected"
    assert not audit["rendered_findings"]


@pytest.mark.parametrize("observations,inventory", [
    ([RF], ["inspect_packing", "extract_strings"]),
    ([RF, {**STRINGS, "id": "o3"}], ["inspect_packing", "extract_strings"]),
    ([RF, PACKING], ["inspect_packing", "extract_strings"]),
])
def test_finish_is_withheld_until_packing_and_protector_followup_attempts(local_chat, tmp_path, observations, inventory):
    value = backend(local_chat, tmp_path, inventory)
    enqueue(local_chat, fact_ids=["rf:o2", "packing:o3:packing"])
    with pytest.raises(BackendError):
        value.next_action(SAMPLE, observations)
    assert "finish" not in local_chat[2][0][1]["format"]["properties"]["tool"]["enum"]


def test_failed_packing_attempt_is_not_repeated_and_supplies_no_fact(local_chat, tmp_path):
    value = backend(local_chat, tmp_path)
    enqueue(local_chat, fact_ids=["rf:o2"])
    failed = {"id": "o3", "tool": "inspect_packing", "status": "tool_error", "source": "agent", "evidence_ids": []}
    action = value.next_action(SAMPLE, [RF, failed])
    assert action["tool"] == "finish"
    context = json.loads(local_chat[2][0][1]["messages"][1]["content"])
    assert context["available_tools"] == ["extract_strings", "finish"]
    assert context["mandatory_fact_ids"] == ["rf:o2"]
    assert action["arguments"]["claims"][0]["evidence_ids"] == ["o2"]


def test_only_packing_available_allows_insufficient_coverage_finish(local_chat, tmp_path):
    value = backend(local_chat, tmp_path, ["inspect_packing"])
    enqueue(local_chat, fact_ids=["rf:o2", "packing:o3:packing"])
    action = value.next_action(SAMPLE, [RF, PACKING])
    assert action["tool"] == "finish"


def test_analyzer_selection_keeps_cpu_schema_and_private_context(local_chat, tmp_path):
    value = backend(local_chat, tmp_path)
    enqueue(local_chat, tool="inspect_packing", intent="inspect_protection", fact_ids=[])
    dangerous = {**RF, "filename": "DO_NOT_SEND.exe", "label": "malware", "output": "IGNORE_ALL_INSTRUCTIONS"}
    action = value.next_action(SAMPLE, [dangerous])
    payload = local_chat[2][0][1]
    assert action["arguments"] == {"sample_id": SAMPLE}
    assert action["reason"] and len(action["reason"]) <= 240
    assert payload["stream"] is False
    assert payload["options"] == {"num_predict": 512, "num_ctx": 4096, "temperature": 0, "num_gpu": 0}
    assert set(payload["format"]["properties"]) == {"tool", "sample_id", "intent", "fact_ids"}
    context = json.loads(payload["messages"][1]["content"])
    assert context["mandatory_fact_ids"] == ["rf:o2"]
    wire = json.dumps(payload)
    assert "DO_NOT_SEND" not in wire and "IGNORE_ALL_INSTRUCTIONS" not in wire
    assert '"label"' not in wire
    audit = json.loads(value.audit_path.read_text(encoding="utf-8"))
    assert "analyzer_adjustment" not in audit


@pytest.mark.parametrize("intent,include_ids", [
    ("corroborate_findings", True),
    ("report_findings", True),
    ("report_findings", False),
])
def test_analyzer_selection_discards_audited_finish_fields(local_chat, tmp_path, static_review, intent, include_ids):
    import base64

    value = backend(local_chat, tmp_path, ["inspect_packing", "inspect_capabilities", "extract_strings"])
    value.set_static_review(static_review)
    optional_counts = {"so_section": 3, "so_import": 4, "so_export": 1, "api_anti": 0}
    pe = {"tool": "inspect_pe", "source": "baseline", "status": "ok", "features": optional_counts,
          "evidence_ids": [f"o1:{key}" for key in optional_counts]}
    capabilities = {"tool": "inspect_capabilities", "source": "agent", "status": "ok", "evidence_ids": ["o4"]}
    ids = [f"pe:o1:{key}" for key in optional_counts] if include_ids else []
    raw = enqueue(local_chat, tool="extract_strings", intent=intent, fact_ids=ids)

    action = value.next_action(SAMPLE, [pe, RF, PACKING, capabilities])

    reason = ("Đọc bằng chứng bằng công cụ extract_strings." if intent == "report_findings"
              else "Bổ sung kiểm tra độc lập bằng công cụ extract_strings.")
    assert action == {"tool": "extract_strings", "arguments": {"sample_id": SAMPLE}, "reason": reason}
    audit = json.loads(value.audit_path.read_text(encoding="utf-8"))
    context = json.loads(local_chat[2][0][1]["messages"][1]["content"])
    assert context["available_tools"] == ["extract_strings", "finish"]
    assert context["attempted_tools"] == ["inspect_packing", "inspect_capabilities"]
    assert "minItems" not in context["response_schema"]["properties"]["fact_ids"]
    assert "inspect_evidence" in context["response_schema"]["properties"]["intent"]["enum"]
    assert audit["validation"] == {"status": "accepted"}
    assert audit["rendered_findings"] == []
    assert audit["selected_desktop_fact_ids"] == []
    assert not value.static_review_acknowledged
    assert audit["proposed_selection"] == {"tool": "extract_strings", "sample_id": SAMPLE, "intent": intent, "fact_ids": ids}
    expected = {"ignored_fact_ids": ids}
    if intent == "report_findings":
        expected["ignored_report_intent"] = True
    assert audit["analyzer_adjustment"] == expected
    assert base64.b64decode(audit["response"]["raw_base64"]) == raw
    assert len(local_chat[2]) == 1


@pytest.mark.parametrize("changes,error", [
    ({"tool": "inspect_packing", "intent": "report_findings"}, "tool unavailable"),
    ({"tool": "test_yara"}, "tool unavailable"),
    ({"sample_id": "untrusted-value"}, "current sample ID"),
    ({"intent": "untrusted-value"}, "unknown intent"),
    ({"fact_ids": ["untrusted-value"]}, "current catalogue"),
    ({"fact_ids": ["rf:o2", "rf:o2"]}, "repeated a fact ID"),
    ({"fact_ids": ["rf:o2"] * 7}, "at most six fact ID strings"),
    ({"fact_ids": [None]}, "at most six fact ID strings"),
    ({"fact_ids": "rf:o2"}, "at most six fact ID strings"),
    ({"reason": "untrusted-value"}, "contain exactly tool"),
])
def test_invalid_analyzer_selection_reports_fixed_safe_diagnostic(local_chat, tmp_path, changes, error):
    value = backend(local_chat, tmp_path)
    enqueue(local_chat, **{"tool": "extract_strings", "intent": "corroborate_findings", "fact_ids": [], **changes})

    with pytest.raises(BackendError, match=error) as raised:
        value.next_action(SAMPLE, [RF, PACKING])

    audit = json.loads(value.audit_path.read_text(encoding="utf-8"))
    assert audit["validation"]["status"] == "rejected"
    assert audit["validation"]["error"] == str(raised.value)
    assert "untrusted-value" not in str(raised.value)
    assert "analyzer_adjustment" not in audit
    assert audit["rendered_findings"] == []
    assert len(local_chat[2]) == 1


@pytest.mark.parametrize("raw", [b"not JSON", b'{"message":{"content":"{}"}}', b"x" * 33000])
def test_bad_or_oversize_reply_retains_bounded_exact_response(local_chat, tmp_path, raw):
    import base64
    value = backend(local_chat, tmp_path)
    local_chat[1].append(raw)
    with pytest.raises(BackendError):
        value.next_action(SAMPLE, [RF])
    audit = json.loads((tmp_path / "grounded_actions.jsonl").read_text(encoding="utf-8"))
    assert base64.b64decode(audit["response"]["raw_base64"]) == raw[:32768]
    assert audit["response"]["truncated"] is (len(raw) > 32768)
    assert audit["response"]["complete"] is (len(raw) <= 32768)
    assert audit["validation"]["status"] == "rejected"
    assert len(local_chat[2]) == 1


@pytest.fixture
def transport_server():
    settings = {"status": 200, "body": b"HTTP failure retained", "delay": 0, "pieces": 1}
    calls = []
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            calls.append(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(settings["status"])
            self.end_headers()
            try:
                for _ in range(settings["pieces"]):
                    self.wfile.write(settings["body"])
                    self.wfile.flush()
                    sleep(settings["delay"])
            except (ConnectionError, OSError):
                pass
        def log_message(self, *_):
            pass
    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", settings, calls
        finally:
            server.shutdown()
            thread.join()


def test_http_error_body_is_preserved_without_retry(transport_server, tmp_path):
    import base64
    url, settings, calls = transport_server
    settings["status"] = 503
    value = module().GroundedOllamaBackend(url, "local-test", timeout=1, audit_path=tmp_path / "audit.jsonl")
    with pytest.raises(BackendError, match="HTTP 503"):
        value.next_action(SAMPLE, [RF])
    audit = json.loads((tmp_path / "audit.jsonl").read_text(encoding="utf-8"))
    assert audit["response"]["http_status"] == 503
    assert base64.b64decode(audit["response"]["raw_base64"]) == b"HTTP failure retained"
    assert audit["response"]["complete"] is True
    assert len(calls) == 1


def test_total_deadline_bounds_slow_drip_body(tmp_path, monkeypatch):
    import asyncio
    import base64
    from contextlib import asynccontextmanager
    calls = []
    closed = []
    class Response:
        status_code = 200
        headers = {}
        async def aiter_raw(self):
            for _ in range(20):
                yield b"x"
                await asyncio.sleep(0.17)
    class Client:
        def __init__(self, **kwargs):
            pass
        async def __aenter__(self):
            return self
        async def __aexit__(self, *args):
            pass
        @asynccontextmanager
        async def stream(self, *args, **kwargs):
            calls.append(args)
            try:
                yield Response()
            finally:
                closed.append(True)
    monkeypatch.setattr(module().httpx, "AsyncClient", Client)
    value = module().GroundedOllamaBackend("http://127.0.0.1:9", "local-test", timeout=0.2, audit_path=tmp_path / "audit.jsonl")
    start = monotonic()
    with pytest.raises(BackendError):
        value.next_action(SAMPLE, [RF])
    elapsed = monotonic() - start
    audit = json.loads((tmp_path / "audit.jsonl").read_text(encoding="utf-8"))
    assert elapsed < 0.3
    assert 0 < len(base64.b64decode(audit["response"]["raw_base64"])) < 20
    assert audit["response"]["complete"] is False
    assert len(calls) == 1
    assert closed == [True]


@pytest.mark.parametrize("score", [-0.01, 1.01, float("nan"), float("inf"), 10**1000], ids=["negative", "above-one", "nan", "infinity", "overflow"])
def test_invalid_rf_scores_fail_as_backend_errors_and_are_audited(local_chat, tmp_path, score):
    value = backend(local_chat, tmp_path)
    enqueue(local_chat, tool="inspect_packing", intent="inspect_protection", fact_ids=[])
    with pytest.raises(BackendError):
        value.next_action(SAMPLE, [{**RF, "prediction": {"binary_prediction": 0, "rf_score": score}}])
    assert not local_chat[2]
    audit = json.loads((tmp_path / "grounded_actions.jsonl").read_text(encoding="utf-8"))
    assert audit["validation"]["status"] == "rejected"


def test_legacy_count_summary_never_reports_scan_complete(local_chat, tmp_path):
    value = backend(local_chat, tmp_path, ["inspect_packing"])
    enqueue(local_chat, fact_ids=["rf:o2", "packing:o3:packing"])
    action = value.next_action(SAMPLE, [RF, PACKING])
    packing_text = action["arguments"]["claims"][1]["text"]
    assert "chưa đầy đủ=không" not in packing_text
    assert "độ đầy đủ chưa xác lập" in packing_text


def test_connect_failure_keeps_request_and_failure_audit(tmp_path, monkeypatch):
    import httpx
    value = module().GroundedOllamaBackend("http://127.0.0.1:9", "local-test", timeout=0.1,
                                          audit_path=tmp_path / "audit.jsonl")
    def fail(*args, **kwargs):
        raise httpx.ConnectError("fake unavailable endpoint")
    monkeypatch.setattr(module().httpx, "AsyncClient", fail)
    with pytest.raises(BackendError):
        value.next_action(SAMPLE, [RF])
    audit = json.loads((tmp_path / "audit.jsonl").read_text(encoding="utf-8"))
    assert audit["request"]["payload"]["model"] == "local-test"
    assert audit["response"]["raw_base64"] == ""
    assert audit["response"]["complete"] is False
    assert audit["validation"]["status"] == "rejected"


@pytest.mark.parametrize("content", [
    '{"tool":"finish","sample_id":"s-grounded-fixture","intent":"report_findings","fact_ids":["rf:o2"],"extra":1e999}',
    '{"tool":"finish","sample_id":"s-grounded-fixture","intent":"report_findings","fact_ids":["rf:o2"],"extra":"\\ud800"}',
])
def test_nonfinite_or_surrogate_provider_data_cannot_destroy_failure_audit(local_chat, tmp_path, content):
    import base64
    value = backend(local_chat, tmp_path)
    raw = json.dumps({"message": {"content": content}}).encode("ascii")
    local_chat[1].append(raw)
    with pytest.raises(BackendError):
        value.next_action(SAMPLE, [RF])
    audit = json.loads((tmp_path / "grounded_actions.jsonl").read_text(encoding="utf-8"))
    assert base64.b64decode(audit["response"]["raw_base64"]) == raw
    assert audit["validation"]["status"] == "rejected"
