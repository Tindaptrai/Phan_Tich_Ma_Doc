"""The frozen course review loop with an independent EMBER predictor. See test_loop_sync."""
from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
from time import monotonic
from uuid import uuid4
from agent_rf.agent import (BackendError, EXTERNAL_TOOLS, FEATURE_NAMES, SCHEMA_VERSION, _LIMITATIONS,
                            _markdown, _model_observation, _observation_evidence, _rejected_finish,
                            _validate_action, _validate_claims, resolve_sample)
from agent_rf.tools import StaticTools
from .ember_runtime import load_pair, predict
from .ember_features import DOMAIN


class EmberTools(StaticTools):
    def _predict(self):
        if self.domain!=DOMAIN:
            raise ValueError("Wrong domain for EMBER21")
        try:
            pair=load_pair(self.model_path,self.model_path.with_suffix(".json"))
            prediction,_=predict(pair,self.sample,self.run("inspect_pe"))
            return {"status":"ok","prediction":prediction}
        except (ValueError, OSError, ImportError) as exc:
            return {"status":"model_error","error":str(exc)[:300]}


def analyze_sample(
    sample: Path, data_root: Path, model_path: Path, output: Path, *,
    backend, max_steps: int = 6, tool_config: dict | None = None, domain: str = DOMAIN,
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
    tools = EmberTools(sample, model_path, domain, tool_config)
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
