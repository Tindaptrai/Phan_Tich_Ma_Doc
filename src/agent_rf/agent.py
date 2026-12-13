"""Keep static analysis, RF output, and bounded model review auditable."""

import json
from copy import deepcopy
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from time import monotonic
from uuid import uuid4

from .backends import (
    MAX_CLAIM_CHARS,
    MAX_CLAIMS,
    MAX_REASON_CHARS,
    MAX_REFERENCES,
    TOOL_DESCRIPTIONS,
    BackendError,
)
from .features import FEATURE_NAMES, SCHEMA_VERSION
from .tools import EXTERNAL_SUMMARY_KEYS, EXTERNAL_TOOLS, StaticTools, resolve_sample

_LIMITATIONS = [
    "Static analysis only. No sample was executed.",
    "An RF score is a model score. Its value does not give a calibrated probability of malware; a high score does not confirm a label.",
    "Tool failures and unavailable tools cannot establish absence.",
    "The dispatcher checks structure and cited evidence IDs. The meaning of model interpretations is not independently verified.",
    "Local external tool output is retained in JSON. Model context contains only statuses and structured summaries.",
]


def _validate_action(action, sample_id: str) -> None:
    if not isinstance(action, dict) or set(action) != {"tool", "arguments", "reason"}:
        raise ValueError("Return exactly tool, arguments, and reason")
    tool, args, reason = action["tool"], action["arguments"], action["reason"]
    if not isinstance(tool, str) or tool not in TOOL_DESCRIPTIONS:
        raise ValueError("The tool is outside the allowlist")
    fields = {"sample_id", "claims"} if tool == "finish" else {"sample_id"}
    if not isinstance(args, dict) or set(args) != fields or args["sample_id"] != sample_id:
        raise ValueError("Arguments must use the fixed sample_id and only the fields for this tool")
    if not isinstance(reason, str) or not reason.strip() or len(reason) > MAX_REASON_CHARS:
        raise ValueError("Provide a short, nonempty reason")


def _validate_claims(claims, evidence: dict) -> None:
    if not isinstance(claims, list) or len(claims) > MAX_CLAIMS:
        raise ValueError("Provide a bounded claims list")
    for claim in claims:
        if not isinstance(claim, dict) or set(claim) != {"text", "evidence_ids"}:
            raise ValueError("Each claim requires text and evidence_ids")
        text, refs = claim["text"], claim["evidence_ids"]
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_CLAIM_CHARS:
            raise ValueError("Each claim needs short, nonempty text")
        if (not isinstance(refs, list) or not 1 <= len(refs) <= MAX_REFERENCES
                or any(not isinstance(ref, str) or ref not in evidence for ref in refs)):
            raise ValueError("Each claim must cite registered evidence from a successful observation")


def _rejected_finish(claims, step: int, reason: str) -> dict:
    """Keep bounded previews of rejected proposals, never evidence or accepted claims."""
    audit = {"step": step, "reason": reason, "claims": [],
             "malformed": not isinstance(claims, list), "truncated": False}
    if not isinstance(claims, list):
        return audit
    audit["truncated"] = len(claims) > MAX_CLAIMS
    for claim in claims[:MAX_CLAIMS]:
        preview = {"text": "", "evidence_ids": [], "malformed": False, "truncated": False}
        if not isinstance(claim, dict):
            preview["malformed"] = True
        else:
            preview["malformed"] = set(claim) != {"text", "evidence_ids"}
            text, refs = claim.get("text"), claim.get("evidence_ids")
            if not isinstance(text, str) or not text.strip():
                preview["malformed"] = True
            else:
                preview["text"] = "".join(char if char.isprintable() else " " for char in text[:MAX_CLAIM_CHARS])
                preview["truncated"] = len(text) > MAX_CLAIM_CHARS
            if not isinstance(refs, list) or not refs:
                preview["malformed"] = True
            else:
                preview["truncated"] |= len(refs) > MAX_REFERENCES
                for ref in refs[:MAX_REFERENCES]:
                    if not isinstance(ref, str):
                        preview["malformed"] = True
                        continue
                    preview["evidence_ids"].append("".join(char if char.isprintable() else " " for char in ref[:120]))
                    preview["truncated"] |= len(ref) > 120
        audit["malformed"] |= preview["malformed"]
        audit["truncated"] |= preview["truncated"]
        audit["claims"].append(preview)
    return audit


def _observation_evidence(entry: dict) -> dict:
    if entry["status"] != "ok":
        return {}
    observation_id, tool, result = entry["id"], entry["tool"], entry["result"]
    if tool == "inspect_pe":
        features = {f"{observation_id}:{key}": value for key, value in result["evidence"].items()}
        return {observation_id: {"tool": tool, "feature_ids": list(features)}, **features}
    if tool == "predict_rf":
        return {observation_id: result["prediction"]}
    if tool in EXTERNAL_SUMMARY_KEYS:
        key = EXTERNAL_SUMMARY_KEYS[tool]
        return {f"{observation_id}:{key}": {"tool": tool, "summary": result["summary"]}}
    # A successful tool invocation only attests to a locally retained output.
    return {observation_id: {"tool": tool, "exit_code": result["exit_code"], "output_retained_locally": True}}


def _model_observation(entry: dict) -> dict:
    shared = {key: entry[key] for key in ("id", "tool", "status", "source", "evidence_ids")}
    if entry["status"] == "ok":
        if entry["tool"] == "inspect_pe":
            shared["features"] = entry["result"]["features"]
        elif entry["tool"] == "predict_rf":
            prediction = entry["result"]["prediction"]
            shared["prediction"] = {key: prediction[key] for key in ("rf_score", "binary_prediction")}
        else:
            shared["output_retained_locally"] = True
            if entry["tool"] in EXTERNAL_SUMMARY_KEYS:
                shared["summary"] = entry["result"]["summary"]
    return shared


def _markdown(report: dict) -> str:
    def safe(value):
        escaped = escape(str(value).encode("utf-8", errors="replace").decode("utf-8"))
        return " ".join(escaped.split()).replace("[", r"\[").replace("]", r"\]")

    lines = [
        "# Static EXE analysis",
        "",
        f"- Sample ID: {report['sample_id']}",
        f"- Status: {report['status']}",
        f"- Domain: {safe(report['domain'])}",
        f"- Backend: {safe(report['backend'])}",
        f"- Backend model: {safe(report['backend_model'] or 'none')}",
        f"- Feature schema: {report['schema_version']}",
        f"- Started: {report['started_utc']}",
        f"- Duration: {report['elapsed_seconds']} s",
        "",
        "## Random Forest",
        "",
    ]
    prediction = report["prediction"]
    if prediction is None:
        lines.append("No RF prediction. See the tool statuses below.")
    else:
        lines.extend([
            f"- Model ID: {safe(prediction['model_id'])}",
            f"- RF model schema: {safe(report['rf_schema_version'])}",
            f"- RF feature count: {report['rf_feature_count']}",
            f"- Score: {prediction['rf_score']:.6f}",
            f"- Binary prediction: {prediction['binary_prediction']}",
            "- The RF score is a model output, not a probability, likelihood, or confidence; a high score does not confirm a label.",
        ])
        if prediction.get("status"):
            lines.append(f"- RF model status: {safe(prediction['status'])}")
    lines.extend(["", "## Observations", ""])
    for observation in report["observations"]:
        keys = ", ".join(observation["evidence_ids"])
        message = observation["result"].get("error")
        detail = f" ({safe(message)})" if message else ""
        lines.append(f"- {observation['id']} {observation['tool']}: {observation['status']}{detail}")
        if keys:
            lines.append(f"  Evidence: {keys}")
        if "summary" in observation["result"]:
            lines.append("  " + ", ".join(
                f"{key}: {value}" for key, value in observation["result"]["summary"].items()
            ))
    policy = report["review_policy"]
    lines.extend([
        "", "## Review policy", "",
        f"- External tool required before finish: {policy['require_external_tool']}",
        f"- Agent-selected external attempts: {', '.join(policy['external_attempts']) or 'none'}",
        f"- Policy satisfied: {policy['satisfied']}",
        "", "## Model interpretations", "",
        "Free-text claims below are model interpretations. Their meaning is not independently verified; the dispatcher checks structure and evidence IDs only.",
        "",
    ])
    if not report["claims"]:
        lines.append("No claims were accepted.")
    for claim in report["claims"]:
        lines.append(f"- {safe(claim['text'])} ({', '.join(claim['evidence_ids'])})")
    if report["errors"]:
        lines.extend(["", "## Review reasons", ""])
        lines.extend(f"- {error['status']}: {safe(error['message'])}" for error in report["errors"])
    lines.extend(["", "## Limitations", ""])
    lines.extend(f"- {limitation}" for limitation in report["limitations"])
    return "\n".join(lines) + "\n"


def analyze_sample(
    sample: Path, data_root: Path, model_path: Path, output: Path, *,
    backend, max_steps: int = 6, tool_config: dict | None = None, domain: str = "course_lab",
) -> dict:
    """Run local baseline tools followed by at most max_steps backend actions."""
    if type(max_steps) is not int or not 1 <= max_steps <= 12:
        raise ValueError("max_steps must be an integer between 1 and 12")
    sample = resolve_sample(sample, data_root)
    output = output.resolve()
    destinations = [output / name for name in ("report.json", "report.md", "agent_trace.jsonl")]
    for path in destinations:
        if path.exists() or path.is_symlink():
            raise FileExistsError(f"Report target already exists at {path}. Use a new output directory.")
    if {sample, model_path.resolve()} & {path.resolve() for path in destinations}:
        raise ValueError("Report paths cannot overwrite the input sample or RF artifact")
    tools = StaticTools(sample, model_path, domain, tool_config)
    available_external_tools = tuple(tools.available_external_tools())
    set_available_tools = getattr(backend, "set_available_tools", None)
    if callable(set_available_tools):
        set_available_tools(list(available_external_tools))
    started = datetime.now(timezone.utc).isoformat()
    start_clock = monotonic()
    sample_id = "s-" + uuid4().hex
    limits = _LIMITATIONS.copy()
    if domain == "synthetic_fixture":
        limits.append("Synthetic fixture. Functional smoke test only. No malware accuracy was measured.")
    if backend.name == "fixture_backend":
        limits.append("The fixture backend follows deterministic scripted actions without a live model.")
    report = {
        "sample_id": sample_id,
        "sha256": None,
        "domain": domain,
        "backend": backend.name,
        "backend_model": backend.model,
        "schema_version": SCHEMA_VERSION,
        "rf_schema_version": None,
        "rf_feature_count": None,
        "rf_model_id": None,
        "prediction": None,
        "started_utc": started,
        "max_steps": max_steps,
        "status": "needs_review",
        "observations": [],
        "evidence": {},
        "errors": [],
        "claims": [],
        "rejected_claims": [],
        "limitations": limits,
        "tool_availability": {
            "available_external_tools": list(available_external_tools),
            "meaning": "configured_files_present_not_success",
        },
        "review_policy": {
            "require_external_tool": bool(getattr(backend, "requires_external_review", False)),
            "external_attempts": [],
            "satisfied": not bool(getattr(backend, "requires_external_review", False)),
        },
    }
    trace = []

    def review_policy():
        required = report["review_policy"]["require_external_tool"]
        attempts = [entry["tool"] for entry in report["observations"]
                    if entry["source"] == "agent" and entry["tool"] in EXTERNAL_TOOLS]
        return {"require_external_tool": required, "external_attempts": attempts,
                "satisfied": not required or bool(attempts)}

    def event(kind: str, **details):
        trace.append(deepcopy({
            "event": kind, "elapsed_seconds": round(monotonic() - start_clock, 6),
            "sample_id": sample_id, "domain": domain, "backend": backend.name,
            "backend_model": backend.model, "schema_version": SCHEMA_VERSION,
            "rf_schema_version": report["rf_schema_version"],
            "review_policy": review_policy(), **details,
        }))

    def record_error(status: str, message: str, **details):
        error = {"status": status, "message": message, **details}
        report["errors"].append(error)
        event("error", **error)

    def observe(tool: str, source: str):
        before = monotonic()
        result = deepcopy(tools.run(tool))
        observation = {
            "id": f"o{len(report['observations']) + 1}", "tool": tool, "source": source,
            "status": result["status"], "result": result,
            "elapsed_seconds": round(monotonic() - before, 6),
        }
        evidence = _observation_evidence(observation)
        observation["evidence_ids"] = list(evidence)
        report["observations"].append(observation)
        report["evidence"].update(evidence)
        event("observation", observation=_model_observation(observation))
        if result["status"] != "ok":
            record_error(result["status"], result["error"], observation_id=observation["id"])
        return result

    event("started", started_utc=started, max_steps=max_steps, limitations=limits)
    pe = observe("inspect_pe", "baseline")
    rf = observe("predict_rf", "baseline")
    report["sha256"] = pe["sha256"]
    if rf["status"] == "ok":
        report["prediction"] = deepcopy(rf["prediction"])
        report["rf_model_id"] = rf["prediction"]["model_id"]
        report["rf_schema_version"] = rf["prediction"]["schema_version"]
        report["rf_feature_count"] = rf["prediction"].get("feature_count", len(FEATURE_NAMES))
        if rf["prediction"].get("status") == "candidate_not_frozen":
            limits.append("The RF import candidate is not frozen. This run does not measure held-out performance.")
    dispatched = set()
    for step in range(1, max_steps + 1):
        if report["review_policy"]["require_external_tool"] and not available_external_tools:
            record_error("no_external_tools_available", "No configured external analyzer files are available for live review")
            break
        observations = [_model_observation(entry) for entry in report["observations"]]
        try:
            action = backend.next_action(sample_id, deepcopy(observations))
        except BackendError as error:
            record_error("backend_error", str(error), step=step)
            break
        try:
            _validate_action(action, sample_id)
        except ValueError as error:
            record_error("invalid_action", str(error), step=step)
            break
        tool = action["tool"]
        event("action", step=step, tool=tool, reason=action["reason"])
        if tool == "finish":
            if not review_policy()["satisfied"]:
                record_error("external_review_required", "An Agent-selected external tool attempt is required before finish", step=step)
                break
            try:
                _validate_claims(action["arguments"]["claims"], report["evidence"])
            except ValueError as error:
                rejected = _rejected_finish(action["arguments"]["claims"], step, str(error))
                report["rejected_claims"].append(rejected)
                event("rejected_finish", **rejected)
                record_error("invalid_evidence", str(error), step=step)
                break
            report["claims"] = deepcopy(action["arguments"]["claims"])
            if not report["errors"]:
                report["status"] = "completed"
            break
        if (report["review_policy"]["require_external_tool"] and tool in EXTERNAL_TOOLS
                and tool not in available_external_tools):
            record_error("unavailable_tool", "The selected external tool is unavailable for this run", tool=tool, step=step)
            break
        if tool in dispatched:
            record_error("repeated_tool", f"{tool} was already requested", step=step)
            break
        dispatched.add(tool)
        observe(tool, "agent")
    else:
        record_error("budget_exhausted", "The backend did not finish within the action budget")

    report["review_policy"] = review_policy()
    report["elapsed_seconds"] = round(monotonic() - start_clock, 6)
    event("finished", status=report["status"], rf_model_id=report["rf_model_id"])
    output.mkdir(parents=True, exist_ok=True)
    contents = [
        json.dumps(report, indent=2, allow_nan=False) + "\n",
        _markdown(report),
        "".join(json.dumps(entry, allow_nan=False) + "\n" for entry in trace),
    ]
    for path, content in zip(destinations, contents):
        with path.open("x", encoding="utf-8") as stream:
            stream.write(content)
    return report
