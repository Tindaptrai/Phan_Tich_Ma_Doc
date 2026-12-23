"""Read one bounded PE snapshot with the externally pinned course RF release.

The selected executable is only read. RF facts and selected evidence findings
remain separate; the original engine reports are retained without rewriting.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
from dataclasses import dataclass
from hashlib import sha256
from html import escape
from pathlib import Path
from time import monotonic
from typing import Callable
from uuid import uuid4

from agent_rf import candidate_evaluation as release_api
from agent_rf.agent import analyze_sample
from agent_rf.features import MAX_FILE_BYTES, extract_features
from agent_rf.import_candidate import predict_import_candidate

from .agent_report import build_agent_report, report_markdown, unavailable_report
from .rf_explanation import explain_prediction
from .assessment import build_assessment
from .capa_evidence import summarize_capa
from .grounded_backend import GroundedOllamaBackend
from .threat_evidence import analyze_static_evidence


_HASH = re.compile(r"[0-9a-f]{64}")
_ORIGINAL_CPU_ENDPOINT = "http://127.0.0.1:11434"
_DESKTOP_CPU_ENDPOINT = "http://127.0.0.1:11435"
PORTABLE_CPU = "portable-loopback"
PORTABLE_ENDPOINTS = (_DESKTOP_CPU_ENDPOINT, "http://127.0.0.1:21435", "http://127.0.0.1:31435")
_REPORTS = {"app_json": "desktop_report.json", "app_md": "desktop_report.md",
            "app_events": "app_events.jsonl", "core_json": "core/report.json",
            "core_md": "core/report.md", "agent_trace": "core/agent_trace.jsonl",
            "grounded_audit": "grounded_actions.jsonl", "yara_draft": "yara_draft.yar"}


@dataclass(frozen=True)
class AppSettings:
    release_record: Path
    release_sha256: str
    runs_root: Path
    prepare_script: Path | None = None
    prepare_sha256: str | None = None
    prepare_endpoint: str | None = None

    def __post_init__(self):
        for name in ("release_record", "runs_root", "prepare_script"):
            value = getattr(self, name)
            if value is None and name == "prepare_script":
                continue
            path = Path(value)
            if not path.is_absolute():
                raise ValueError(f"{name} must be an absolute path")
            object.__setattr__(self, name, Path(os.path.abspath(path)))
        for name in ("release_sha256", "prepare_sha256"):
            value = getattr(self, name)
            if value is None and name == "prepare_sha256":
                continue
            if not isinstance(value, str) or not _HASH.fullmatch(value):
                raise ValueError(f"{name} must be a lowercase SHA-256 digest")
        if (self.prepare_script is None) != (self.prepare_sha256 is None):
            raise ValueError("prepare_script and prepare_sha256 must be configured together")
        if self.prepare_endpoint is not None:
            if self.prepare_endpoint not in (_DESKTOP_CPU_ENDPOINT, PORTABLE_CPU):
                raise ValueError("Desktop CPU preparation endpoint must be the pinned loopback origin")
            if self.prepare_script is None:
                raise ValueError("The dedicated CPU endpoint requires a verified preparation helper")

    @classmethod
    def from_file(cls, path: Path) -> AppSettings:
        path = Path(path).absolute()
        value = json.loads(path.read_text(encoding="utf-8-sig"))
        allowed = {"release_record", "release_sha256", "runs_root", "prepare_script", "prepare_sha256", "prepare_endpoint"}
        if not isinstance(value, dict) or set(value) - allowed:
            raise ValueError("Unknown or malformed desktop application settings")
        value = dict(value)
        helper = value.get("prepare_script")
        if helper is not None:
            helper = Path(helper)
            value["prepare_script"] = helper if helper.is_absolute() else path.parent / helper
        return cls(**value)


def _not_redirected(path: Path) -> None:
    """Check each existing component before resolving or opening a local path."""
    for component in reversed((path, *path.parents)):
        try:
            info = component.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("Redirected paths (symlinks or reparse points) are not allowed")


def _regular(path: Path):
    _not_redirected(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("Input must be a regular file")
    return info


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _comparable_identity(info):
    # Windows Python can return creation time from lstat().st_ctime_ns and
    # metadata change time from fstat().st_ctime_ns for the same unchanged file.
    # Compare ctime only within each API's own before/after baseline.
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            getattr(info, "st_birthtime_ns", None))


def _digest(path: Path) -> str:
    digest = sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _check_lock(settings: AppSettings, record: dict) -> None:
    release_api._check_digest(settings.release_record, settings.release_sha256, "release record")
    if record.get("status") == "frozen_ember21":
        from .ember_runtime import verify_files
        verify_files(record["files"])
    else:
        release_api._verify_files(record["files"])
    if record["package_code"] != release_api._package_code() or record["runtime_versions"] != release_api._runtime_versions():
        raise ValueError("Frozen implementation or runtime changed during analysis")


def _new_run(settings: AppSettings, record: dict | None):
    root = settings.runs_root
    _not_redirected(root)
    protected = [settings.release_record.parent, Path(release_api.__file__).resolve().parent]
    # Plain JSON is safe to inspect even when a lock is invalid. Never deserialize
    # a model here; this only avoids writing a run into a release input directory.
    if record is None:
        try:
            value = json.loads(settings.release_record.read_text(encoding="utf-8-sig"))
            record = value if isinstance(value, dict) else None
        except (OSError, ValueError):
            pass
    if record is not None and isinstance(record.get("files"), dict):
        for value in record["files"].values():
            if isinstance(value, dict) and isinstance(value.get("path"), str):
                path = Path(value["path"])
                if path.is_absolute():
                    protected.append(path.parent)
    if any(root == path or root.is_relative_to(path) for path in protected):
        raise ValueError("Desktop runs must be outside protected release and engine directories")
    root.mkdir(parents=True, exist_ok=True)
    _not_redirected(root)
    run_id = "desktop-" + uuid4().hex
    run = root / run_id
    run.mkdir(exist_ok=False)
    reports = run / "reports"
    reports.mkdir()
    return run_id, run, reports


def _snapshot(source: Path, run: Path):
    before = _regular(source)
    if before.st_size > MAX_FILE_BYTES:
        raise ValueError("Input exceeds the 20 MiB file limit")
    target_dir = run / "input"
    target_dir.mkdir()
    target = target_dir / "sample.exe"
    digest, total = sha256(), 0
    with source.open("rb") as stream, target.open("xb") as output:
        opened = os.fstat(stream.fileno())
        if (_identity(_regular(source)) != _identity(before)
                or _comparable_identity(opened) != _comparable_identity(before)):
            raise ValueError("Input changed before snapshot capture")
        while True:
            block = stream.read(min(1024 * 1024, MAX_FILE_BYTES + 1 - total))
            if not block:
                break
            total += len(block)
            if total > MAX_FILE_BYTES:
                raise ValueError("Input exceeds the 20 MiB file limit")
            digest.update(block)
            output.write(block)
        if _identity(os.fstat(stream.fileno())) != _identity(opened) or _identity(_regular(source)) != _identity(before):
            raise ValueError("Input changed during snapshot capture")
    expected = digest.hexdigest()
    if total != before.st_size or _digest(target) != expected:
        raise ValueError("Snapshot size or SHA-256 differs from the selected input")
    target.chmod(stat.S_IREAD)
    return target, expected, total


def _private_model(record: dict, run: Path):
    target = run / "private_model"
    target.mkdir()
    model = target / "candidate.joblib"
    paths = []
    for role, destination in (("model", model), ("metadata", model.with_suffix(".json"))):
        binding = record["files"][role]
        raw = Path(binding["path"]).read_bytes()
        if sha256(raw).hexdigest() != binding["sha256"]:
            raise ValueError(f"{role} SHA-256 changed before private copy")
        with destination.open("xb") as stream:
            stream.write(raw)
        destination.chmod(stat.S_IREAD)
        paths.append((destination, binding["sha256"]))
    _check_private(paths)
    return model, paths


def _check_private(paths):
    for path, expected in paths:
        _regular(path)
        if _digest(path) != expected:
            raise ValueError("Private model or sidecar SHA-256 changed")


def _verified_helper(settings: AppSettings) -> Path:
    if settings.prepare_script is None:
        raise ValueError("Configure the trusted CPU preparation helper before Agent analysis")
    helper = settings.prepare_script
    _regular(helper)
    if _digest(helper) != settings.prepare_sha256:
        raise ValueError("CPU preparation helper SHA-256 changed")
    return helper


def _helper_command(helper: Path) -> list[str]:
    shell = (Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
             if os.name == "nt" else "powershell.exe")
    return [str(shell), "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(helper)]


def check_startup_session(settings: AppSettings) -> str:
    """Check only the local session record. Never use this receipt to authorize inference."""
    if settings.prepare_endpoint != PORTABLE_CPU:
        raise ValueError("This helper does not support a separate session check")
    helper = _verified_helper(settings)
    outcome = subprocess.run(
        [*_helper_command(helper), "-CheckSessionOnly"], cwd=str(helper.parent),
        stdin=subprocess.DEVNULL, capture_output=True, shell=False, timeout=18,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
    )
    _verified_helper(settings)
    if outcome.returncode or len(outcome.stdout) > 4096:
        raise RuntimeError("Desktop session check did not complete")
    receipt = json.loads(outcome.stdout)
    if (not isinstance(receipt, dict) or receipt.get("status") != "session_checked"
            or receipt.get("endpoint") not in PORTABLE_ENDPOINTS
            or receipt.get("action") not in ("none", "archived", "preserved", "deferred")):
        raise ValueError("Unexpected desktop session check receipt")
    return receipt["action"]


def _prepare_runtime(settings: AppSettings, run: Path) -> str | None:
    helper = _verified_helper(settings)
    logs = run / "logs"
    logs.mkdir(exist_ok=True)
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    stdout_path = logs / "prepare_agent.stdout.log"
    stderr_path = logs / "prepare_agent.stderr.log"
    with stdout_path.open("xb") as out, stderr_path.open("xb") as err:
        outcome = subprocess.run(
            _helper_command(helper),
            cwd=str(helper.parent), stdout=out, stderr=err, shell=False, timeout=480, creationflags=flags,
        )
    if outcome.returncode:
        with stderr_path.open("rb") as log:
            first_line = log.readline(512).decode("utf-8-sig", errors="replace").strip()
        detail = f"\n{first_line}" if first_line else ""
        raise RuntimeError(f"CPU preparation exited with code {outcome.returncode}. "
                           f"See logs/prepare_agent.stderr.log.{detail}")
    if _digest(helper) != settings.prepare_sha256:
        raise ValueError("CPU preparation helper SHA-256 changed while running")
    if settings.prepare_endpoint is not None:
        with stdout_path.open("rb") as log:
            raw = log.read(4097)
        try:
            receipt = json.loads(raw) if len(raw) <= 4096 else None
        except (ValueError, RecursionError):
            receipt = None
        allowed = PORTABLE_ENDPOINTS if settings.prepare_endpoint == PORTABLE_CPU else (settings.prepare_endpoint,)
        if (not isinstance(receipt, dict) or receipt.get("status") != "cpu_ready"
                or receipt.get("endpoint") not in allowed
                or type(receipt.get("pid")) is not int or receipt["pid"] <= 0
                or type(receipt.get("size_vram")) is not int or receipt["size_vram"] != 0):
            raise RuntimeError("CPU readiness was not verified for the dedicated desktop endpoint. "
                               "See logs/prepare_agent.stdout.log.")
        return receipt["endpoint"]
    return None


def _agent_config(record: dict, audit_path: Path, *, prepared_endpoint: str | None = None):
    binding = record["files"]["config"]
    raw = Path(binding["path"]).read_bytes()
    if sha256(raw).hexdigest() != binding["sha256"]:
        raise ValueError("Agent config SHA-256 changed")
    config = json.loads(raw.decode("utf-8-sig"))
    if not isinstance(config, dict) or set(config) - {"backend", "ollama", "tools", "max_steps"} or config.get("backend") != "ollama":
        raise ValueError("Frozen Agent config must select the real Ollama backend")
    ollama = config.get("ollama")
    if not isinstance(ollama, dict) or set(ollama) - {"url", "model", "mode", "timeout_seconds", "cpu_only"}:
        raise ValueError("Malformed frozen Ollama settings")
    origin = ollama.get("url", _ORIGINAL_CPU_ENDPOINT)
    if prepared_endpoint is not None:
        if origin != _ORIGINAL_CPU_ENDPOINT or prepared_endpoint not in PORTABLE_ENDPOINTS:
            raise ValueError("The dedicated desktop endpoint requires the frozen CPU Ollama origin")
        origin = prepared_endpoint
    backend = GroundedOllamaBackend(origin, ollama.get("model"),
                                    timeout=ollama.get("timeout_seconds", 120), audit_path=audit_path)
    return backend, config.get("tools")


def _markdown(result: dict) -> str:
    def safe(value):
        return " ".join(escape(str(value)).split()).replace("[", r"\[").replace("]", r"\]")
    lines = ["# AgentRF desktop report", "", f"- Run: {result['run_id']}", f"- Mode: {result['mode']}",
             f"- Status: {result['status']}", f"- Original name (local only): {safe(result['input']['original_name'])}",
             f"- SHA-256: {result['input']['sha256'] or 'unavailable'}", f"- Bytes: {result['input']['size']}",
             f"- Known dataset role: {result['input']['known_role']}", ""]
    if result.get("agent_report"):
        lines.append(report_markdown(result["agent_report"]))
    lines += ["## RF model facts", ""]
    prediction = result["prediction"]
    if prediction is None:
        lines.append("No RF prediction is available. This is not a class-0 decision.")
    else:
        lines += [f"- Model: {safe(prediction['model_id'])}", f"- Binary class: {prediction['binary_prediction']}",
                  f"- RF score: {prediction['rf_score']}",
                  f"- RF schema: {safe(prediction.get('schema_version'))} ({prediction.get('feature_count')} features)",
                  "- Class and score are model facts, not proof of safety or malware and not a calibrated probability."]
    lines += [f"- External release status: {safe(result['release']['release_status'])}",
              f"- Original artifact status: {safe(result['release']['artifact_status'])}", "", "## Measured observations", ""]
    for observation in result["observations"]:
        lines.append(f"- {safe(observation['id'])} {safe(observation['tool'])}: {safe(observation['status'])}")
        if "summary" in observation["result"]:
            lines.append("  " + safe(json.dumps(observation["result"]["summary"], ensure_ascii=False)))
    policy = result["agent_policy"]
    assessment = result["assessment"]
    lines += ["", "## Assessment — manual review scope", "",
              f"- Assessment status: {safe(assessment['status'])}",
              f"- Actual malware label: {safe(assessment['malware_verdict'])}",
              f"- Core workflow status: {safe(policy['core_workflow_status'])}",
              f"- Grounding valid: {safe(assessment['grounding_valid'])}",
              f"- Protection measurements: {safe(json.dumps(assessment['protection'], ensure_ascii=False))}"]
    lines.extend(f"- Review: {safe(reason)}" for reason in assessment["review_reasons"])
    lines.extend(f"- Limitation: {safe(reason)}" for reason in assessment["limitations"])
    lines += ["", "## Findings selected from measured evidence", "",
              "The model selects fact IDs; the constrained renderer writes these findings. They are not raw SLM prose or an actual malware label.",
              f"- Policy: {safe(policy['policy_id'])}", f"- Claims mode: {safe(policy['claims_mode'])}",
              f"- Renderer: {safe(policy['renderer'])}",
              f"- Provider audit: {safe(policy['audit_file'] or 'not used in RF quick mode')}",
              "- Original core reports are retained exactly as generated, including their legacy headings.", ""]
    lines.extend(f"- {safe(claim['text'])}" for claim in result["claims"])
    if not result["claims"]:
        lines.append("No grounded Agent findings were produced.")
    threat = result.get("threat_evidence")
    if threat is not None:
        iocs = [item for item in threat["indicators"] if item["kind"] != "sha256"]
        lines += ["", "## Static evidence for Agent review", "",
                  f"- Collection: {safe(threat['status'])}", f"- Agent review: {safe(threat['agent_review'])}",
                  f"- SHA-256 file fingerprint: {safe(threat['sample_sha256'] or 'unavailable')}",
                  "", "### IOC candidates", ""]
        for item in iocs:
            value = item["value"].replace("://", "[:]//")
            lines.append(f"- {safe(item['id'])} {safe(item['kind'])}: {safe(value)} "
                         f"({safe(item['source'])}, offset {safe(item['offset'])})")
        if not iocs:
            lines.append("No candidate met the collection criteria.")
        lines += ["", "### MITRE ATT&CK static hypotheses", ""]
        for item in threat["attack_hypotheses"]:
            citations = ", ".join(item["evidence_ids"])
            lines.append(f"- {safe(item['technique_id'])} {safe(item['name'])}. {safe(item['reason'])} "
                         f"(evidence {safe(citations)})")
        if not threat["attack_hypotheses"]:
            lines.append("No technique met the built-in PE import and string criteria.")
        capa = threat.get("capa")
        if capa is not None:
            lines += ["", "### ATT&CK hints from capa rule matches", "",
                      f"- capa {safe(capa['version'] or 'version unavailable')} · {safe(capa['status'])} · "
                      f"observation {safe(capa['observation_id'])}",
                      "- These hypotheses summarize static capa matches after the Agent tool loop. "
                      "Runtime behavior requires separate evidence."]
            if capa["matched_rule_count"] is not None:
                lines.append(f"- Matched rules recorded {capa['matched_rule_count']}")
            for hypothesis in capa["attack_hypotheses"]:
                lines.append(f"- {safe(hypothesis['technique_id'])} {safe(hypothesis['name'])}")
                lines.extend(f"  - {safe(rule['name'])} ({rule['match_count']} matches)" for rule in hypothesis["rules"])
            if not capa["attack_hypotheses"]:
                lines.append("No supported capa ATT&CK hint was available.")
            lines.extend(f"- Limitation — {safe(reason)}" for reason in capa["limitations"])
        lines += ["", "### YARA drafts", ""]
        if "yara_draft" in result["report_files"]:
            lines.append("- Rule file: `yara_draft.yar`. Validate against known samples before using these drafts.")
        for item in threat["yara"]["candidates"]:
            citations = ", ".join(item["evidence_ids"])
            lines.append(f"- {safe(item['id'])} ({safe(item['scope'])}). {safe(item['reason'])} "
                         f"(evidence {safe(citations)})")
        if not threat["yara"]["candidates"]:
            lines.append("No rule draft was available.")
        lines.extend(f"- Limitation: {safe(reason)}" for reason in threat["limitations"])
    lines += ["", "## Errors and review reasons", ""]
    lines.extend(f"- {safe(error['stage'])}: {safe(error['status'])}: {safe(error['message'])}" for error in result["errors"])
    lines += ["", "Static inspection only. The selected EXE was never executed or opened as a program.",
              "Unknown, inconclusive, unavailable tools, and zero packing hits do not establish absence of obfuscation."]
    return "\n".join(lines) + "\n"


def analyze_file(path: Path, settings: AppSettings, *, mode: str = "rf", progress: Callable[[str], None] | None = None,
                 prepare_agent: Callable[[], None] | None = None) -> dict:
    if mode not in {"rf", "agent"}:
        raise ValueError("Mode must be exactly rf or agent")
    started = monotonic()
    source = Path(os.path.abspath(path))
    record, bundle, test, release_error = None, None, [], None
    try:
        ember = settings.release_record.name == "release_ember21.json"
        if ember:
            from . import ember_runtime, ember_loop
            record, bundle = ember_runtime.load_release(settings)
        else:
            _, record, bundle, test = release_api._load_release(settings.release_record, settings.release_sha256)
    except Exception as error:
        release_error = error
    run_id, run, reports = _new_run(settings, record)
    unavailable_threat = {"schema": "agentrf_threat_evidence_v1", "status": "unavailable",
                          "sample_sha256": None, "agent_review": "not_selected",
                          "indicators": [], "attack_hypotheses": [], "evidence": [],
                          "yara": {"status": "unavailable", "candidates": [], "source": ""},
                          "limitations": ["No verified static evidence was available for this Agent run."]}
    result = {"schema": "agent_rf_desktop_result_v2", "run_id": run_id, "status": "error", "mode": mode,
              "run_dir": str(run), "report_dir": str(reports), "elapsed_seconds": 0.0,
              "input": {"original_path": str(source), "original_name": source.name, "sha256": None,
                        "size": None, "snapshot_path": None, "known_role": "unregistered"},
              "prediction": None, "features": {}, "observations": [], "claims": [], "errors": [], "events": [],
              "release": {"record": str(settings.release_record), "record_sha256": settings.release_sha256,
                          "model_id": None, "release_status": None, "artifact_status": None}, "report_files": {},
              "assessment": None, "threat_evidence": unavailable_threat if mode == "agent" else None,
              "agent_policy": {"policy_id": "desktop_grounded_ollama_v1", "backend": "desktop_grounded_ollama_v1",
                               "claims_mode": "fact_catalog_selection", "core_workflow_status": "not_run",
                               "renderer": "fact_catalogue_v1", "audit_file": "grounded_actions.jsonl" if mode == "agent" else None}}

    def event(phase, message):
        result["events"].append({"phase": phase, "message": message})
        if progress is not None:
            try:
                progress(message)
            except Exception:
                # A presentation callback cannot discard an analysis report.
                pass

    def failure(stage, error, status="error"):
        result["errors"].append({"stage": stage, "status": status, "message": str(error)[:2000]})
        result["status"] = "needs_review" if result["prediction"] is not None else "error"
        event(stage, str(error)[:2000])

    stage = "release"
    private_paths = []
    core = None
    backend = None
    explanation = None
    try:
        if release_error is not None:
            raise release_error
        metadata = bundle["metadata"]
        result["release"].update(model_id=metadata["model_id"], release_status=record["status"], artifact_status=metadata["status"])
        event("release", "Verified the fixed external release and immutable RF bundle")
        stage = "input"
        event("input", "Capturing a bounded read-only input snapshot")
        snapshot, digest, size = _snapshot(source, run)
        if ember:
            role = bundle["roles"].get(digest, "unregistered")
        else:
            role = "dev" if digest in metadata["train_sha256"] else "test" if any(row["sha256"] == digest for row in test) else "unregistered"
        result["input"].update(sha256=digest, size=size, snapshot_path=str(snapshot), known_role=role)
        stage = "features"
        event("features", "Measuring PE features from the snapshot")
        measured = extract_features(snapshot, expected_sha256=digest)
        result["features"] = measured.get("features", {}).copy()
        result["observations"].append({"id": "o1", "tool": "inspect_pe", "source": "baseline", "status": measured["status"],
                                       "result": measured, "evidence_ids": [f"o1:{key}" for key in measured["evidence"]] if measured["status"] == "ok" else []})
        if measured["status"] != "ok":
            raise ValueError(measured["error"] or "Input PE measurement failed")
        stage = "rf"
        event("rf", "Scoring with the verified RF bundle; no SLM is used for this prediction")
        if ember:
            prediction, result["ember_features"] = ember_runtime.predict(bundle, snapshot, measured)
            event("rf", f"EMBER2024 · {prediction['feature_count']} features · model {prediction['model_id']}")
        else:
            prediction = predict_import_candidate(bundle, snapshot, measured)
        result["prediction"] = prediction
        result["observations"].append({"id": "o2", "tool": "predict_rf", "source": "baseline", "status": "ok",
                                       "result": {"status": "ok", "prediction": prediction}, "evidence_ids": ["o2"]})
        result["status"] = "completed"
        if mode == "agent":
            try:
                explanation = (ember_runtime.explain(bundle, result["ember_features"], prediction) if ember
                               else explain_prediction(bundle, snapshot, measured, prediction))
            except Exception as error:
                # An unavailable explanation cannot change the fixed class, score or Agent actions.
                event("rf_explanation", f"Không thể kiểm chứng phân rã điểm RF ({type(error).__name__}).")
            stage = "static_evidence"
            event(stage, "Collecting IOC candidates, ATT&CK hypotheses and YARA drafts from the verified snapshot")
            threat = analyze_static_evidence(snapshot, expected_sha256=digest)
            result["threat_evidence"] = {**threat, "agent_review": "not_selected"}
            stage = "prepare_agent"
            event(stage, "Preparing the trusted local CPU Ollama runtime")
            prepared_endpoint = None
            if prepare_agent is not None:
                prepare_agent()
            else:
                prepared_endpoint = _prepare_runtime(settings, run)
            if prepared_endpoint is not None:
                event(stage, f"Verified dedicated CPU Ollama endpoint {prepared_endpoint}")
            stage = "agent_integrity"
            _check_lock(settings, record)
            model, private_paths = _private_model(record, run)
            backend, tool_config = _agent_config(record, reports / _REPORTS["grounded_audit"], prepared_endpoint=prepared_endpoint)
            if ember:
                backend.ember21 = True
            backend.set_static_review(threat)
            _check_private(private_paths)
            if _digest(snapshot) != digest:
                raise ValueError("Input snapshot SHA-256 changed before Agent analysis")
            stage = "agent"
            event(stage, "Running the grounded CPU Agent: model-selected tools and fact IDs; renderer findings; raw provider audit retained")
            result["agent_policy"]["core_workflow_status"] = "started"
            dispatch = ember_loop.analyze_sample if ember else analyze_sample
            core = dispatch(snapshot, snapshot.parent, model, reports / "core", backend=backend, max_steps=6,
                                  tool_config=tool_config, domain=metadata["domain"])
            result["observations"] = core["observations"]
            result["agent_policy"]["core_workflow_status"] = core["status"]
            result["claims"] = core["claims"]
            result["errors"].extend({**error, "stage": "agent"} for error in core["errors"])
            result["status"] = "completed" if core["status"] == "completed" and not core["errors"] else "needs_review"
            if core["prediction"] != prediction:
                failure("agent_integrity", "Core RF prediction differs from the direct verified RF facts", "prediction_mismatch")
    except Exception as error:
        if result["agent_policy"]["core_workflow_status"] == "started":
            result["agent_policy"]["core_workflow_status"] = "failed"
        failure(stage, error)
    finally:
        # Preserve any reports the genuine engine produced, including reports
        # produced immediately before a later integrity or serialization error.
        if mode == "agent":
            for key in ("core_json", "core_md", "agent_trace", "grounded_audit"):
                candidate = reports / _REPORTS[key]
                if candidate.is_file():
                    result["report_files"][key] = str(candidate)
            if core is None and "core_json" in result["report_files"]:
                try:
                    retained = json.loads((reports / _REPORTS["core_json"]).read_text(encoding="utf-8"))
                    result["observations"] = retained["observations"]
                    result["claims"] = retained["claims"]
                    result["agent_policy"]["core_workflow_status"] = retained["status"]
                    result["errors"].extend({**error, "stage": "agent"} for error in retained["errors"])
                    core = retained
                except (OSError, ValueError, KeyError, TypeError) as error:
                    failure("core_report", error)
            trace_path = reports / _REPORTS["agent_trace"]
            if trace_path.is_file():
                try:
                    result["events"].extend(json.loads(line) for line in trace_path.read_text(encoding="utf-8").splitlines() if line.strip())
                except (OSError, ValueError) as error:
                    failure("agent_trace", error)
        if record is not None and release_error is None:
            try:
                _check_lock(settings, record)
                _check_private(private_paths)
                if result["input"]["snapshot_path"] and _digest(Path(result["input"]["snapshot_path"])) != result["input"]["sha256"]:
                    raise ValueError("Input snapshot SHA-256 changed during analysis")
            except Exception as error:
                failure("integrity", error)
    failed_integrity = any(error["stage"] in {"integrity", "agent_integrity"} for error in result["errors"])
    valid_core_completed = (mode == "agent" and isinstance(core, dict) and core.get("status") == "completed"
                            and core.get("backend") == "desktop_grounded_ollama_v1" and not core.get("errors")
                            and core.get("prediction") == result["prediction"] and not failed_integrity)
    if mode == "agent":
        if failed_integrity:
            result["threat_evidence"] = unavailable_threat
        threat = result["threat_evidence"]
        if valid_core_completed and backend is not None and backend.static_review_acknowledged:
            threat["agent_review"] = "selected"
        if threat["status"] != "unavailable":
            capa = summarize_capa(result["observations"], expected_sha256=threat["sample_sha256"])
            if capa is not None:
                threat["capa"] = capa
                event("capa_evidence", f"capa evidence {capa['status']} with {len(capa['attack_hypotheses'])} ATT&CK hints")
        if threat["yara"]["source"]:
            draft = reports / _REPORTS["yara_draft"]
            temporary = draft.with_suffix(".tmp")
            try:
                with temporary.open("x", encoding="utf-8", newline="\n") as stream:
                    stream.write(threat["yara"]["source"])
                temporary.rename(draft)
            except OSError as error:
                failure("yara_draft", error)
            else:
                result["report_files"]["yara_draft"] = str(draft)
    try:
        result["assessment"] = build_assessment(result["prediction"], result["observations"],
                                                known_role=result["input"]["known_role"],
                                                agent_completed=valid_core_completed)
    except Exception as error:
        failure("assessment", error)
        # A presentation assessment failure cannot discard the original RF,
        # observations, core reports or provider audit. Unknown is explicit.
        direct = result["prediction"]
        result["assessment"] = {
            "schema": "desktop_assessment_v1", "status": "review_required", "malware_verdict": "not_established",
            "rf_output": {key: direct[key] for key in ("binary_prediction", "rf_score")} if direct else None,
            "protection": {"status": "unknown", "packer_hits": None, "protector_hits": None, "unknown_hits": None,
                           "scan_inconclusive": True, "detections": [], "heuristics_disabled": None},
            "review_reasons": ["Assessment could not be constructed; inspect retained structured observations and original reports."],
            "limitations": ["Static evidence does not establish an actual malware label; assessment construction failed."],
            "measured_findings": [], "grounding_valid": False,
        }
    if mode == "agent" and result["prediction"] is not None and result["assessment"]["status"] == "review_required":
        result["status"] = "needs_review"
    event("assessment", "Evidence assessment: " + result["assessment"]["status"]
          + "; actual malware label not established; core workflow: " + result["agent_policy"]["core_workflow_status"])
    if mode == "agent":
        try:
            result["agent_report"] = build_agent_report(result, explanation)
        except Exception as error:
            failure("agent_report", f"Không thể tổng hợp nhận định ({type(error).__name__}).")
            result["agent_report"] = unavailable_report("Không thể tổng hợp bằng chứng. Các bản ghi gốc vẫn được giữ.")
        event("agent_report", result["agent_report"]["headline"])
    event("finished", f"Analysis finished: {result['status']}")
    result["elapsed_seconds"] = round(monotonic() - started, 6)
    for key in ("app_json", "app_md", "app_events"):
        result["report_files"][key] = str(reports / _REPORTS[key])
    (reports / _REPORTS["app_events"]).write_text("".join(json.dumps(event, ensure_ascii=False, allow_nan=False) + "\n" for event in result["events"]), encoding="utf-8")
    (reports / _REPORTS["app_md"]).write_text(_markdown(result), encoding="utf-8")
    with (reports / _REPORTS["app_json"]).open("x", encoding="utf-8") as output:
        json.dump(result, output, indent=2, ensure_ascii=False, allow_nan=False)
        output.write("\n")
    return result


def export_result(result: dict, destination: Path) -> Path:
    """Copy only named report artifacts; never snapshot or private model bytes."""
    reports = Path(result["report_dir"])
    if not reports.is_absolute():
        raise ValueError("Report directory must be absolute")
    _not_redirected(reports)
    selected = []
    draft_bytes = None
    for key, relative in _REPORTS.items():
        value = result.get("report_files", {}).get(key)
        if value is None:
            continue
        source = Path(value)
        if source != reports / relative:
            raise ValueError("Export accepts only the recorded allowlisted report files")
        _regular(source)
        if key == "yara_draft":
            draft_source = (result.get("threat_evidence") or {}).get("yara", {}).get("source")
            if not draft_source:
                raise ValueError("Recorded YARA draft source is missing")
            draft_bytes = draft_source.encode("utf-8")
            with source.open("rb") as stream:
                if stream.read(len(draft_bytes) + 1) != draft_bytes:
                    raise ValueError("YARA draft differs from the recorded source")
        selected.append((source, relative))
    if not {"app_json", "app_md"} <= result.get("report_files", {}).keys():
        raise ValueError("Application JSON and Markdown reports are required for export")
    destination = Path(os.path.abspath(destination))
    _not_redirected(destination)
    destination.mkdir(parents=True, exist_ok=True)
    output = destination / ("agentrf-report-" + uuid4().hex)
    output.mkdir(exist_ok=False)
    for source, relative in selected:
        target = output / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if relative == _REPORTS["yara_draft"]:
            target.write_bytes(draft_bytes)
        else:
            shutil.copyfile(source, target)
    return output
