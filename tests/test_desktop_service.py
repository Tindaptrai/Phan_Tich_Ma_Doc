"""Desktop wrapper integration uses generated harmless PEs and trusted fixtures only."""

import importlib
import base64
import json
import os
import sys
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from time import sleep

import pytest

from agent_rf.features import MAX_FILE_BYTES
from helpers import make_pe
from test_candidate_evaluation import _prepare, release_inputs
from test_import_candidate import build_producer_candidate_fixture


ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "desktop_app"))


def service():
    assert (ROOT / "desktop_app/agent_rf_desktop/service.py").is_file(), "Desktop analysis service is missing"
    return importlib.import_module("agent_rf_desktop.service")


@pytest.fixture(scope="module")
def source(tmp_path_factory):
    return build_producer_candidate_fixture(tmp_path_factory.mktemp("desktop_harmless_source"))


@pytest.fixture
def inputs(source, tmp_path):
    return release_inputs.__wrapped__(source, tmp_path)


def freeze(inputs, *, config=None):
    if config is not None:
        inputs["config"].write_text(json.dumps(config), encoding="utf-8")
    prepared = _prepare(inputs)
    return service().AppSettings(Path(prepared["record"]), prepared["record_sha256"],
                                 inputs["output"].parent / "desktop-runs")


def assert_reports(result):
    assert result["schema"] == "agent_rf_desktop_result_v2"
    expected = {"schema", "run_id", "status", "mode", "run_dir", "report_dir", "elapsed_seconds",
                           "input", "prediction", "features", "observations", "claims", "errors", "events",
                           "release", "report_files", "assessment", "agent_policy", "threat_evidence"}
    if result["mode"] == "agent":
        expected.add("agent_report")
        report = result["agent_report"]
        assert report["schema"] == "agentrf_agent_report_v2"
        assert report["headline"] in Path(result["report_files"]["app_md"]).read_text(encoding="utf-8")
    assert set(result) == expected
    assert isinstance(result["elapsed_seconds"], float)
    assert Path(result["report_dir"]).is_relative_to(Path(result["run_dir"]))
    for key in ("app_json", "app_md"):
        assert Path(result["report_files"][key]).is_absolute()
        assert Path(result["report_files"][key]).is_file()
    assert json.loads(Path(result["report_files"]["app_json"]).read_text(encoding="utf-8")) == result


def test_service_exposes_the_binding_interface():
    module = service()
    assert callable(module.analyze_file) and callable(module.export_result)


def test_settings_resolves_helper_against_config_parent_and_rejects_relative_roots(tmp_path):
    module = service()
    config = tmp_path / "app.json"
    value = {"release_record": str(tmp_path / "release/release.json"), "release_sha256": "a" * 64,
             "runs_root": str(tmp_path / "runs"), "prepare_script": "helpers/prepare.ps1",
             "prepare_sha256": "b" * 64, "prepare_endpoint": "http://127.0.0.1:11435"}
    config.write_text(json.dumps(value))
    settings = module.AppSettings.from_file(config)
    assert settings.prepare_script == tmp_path / "helpers/prepare.ps1"
    assert settings.prepare_endpoint == "http://127.0.0.1:11435"
    config.write_text(json.dumps({**value, "prepare_endpoint": "http://192.168.1.2:11435"}))
    with pytest.raises(ValueError, match="loopback"):
        module.AppSettings.from_file(config)
    config.write_text(json.dumps({**value, "prepare_script": None, "prepare_sha256": None}))
    with pytest.raises(ValueError, match="helper"):
        module.AppSettings.from_file(config)
    value["runs_root"] = "relative/runs"
    config.write_text(json.dumps(value))
    with pytest.raises(ValueError, match="absolute"):
        module.AppSettings.from_file(config)


def test_rf_uses_real_predictor_on_new_readonly_snapshot_without_agent(inputs, monkeypatch):
    module, settings = service(), freeze(inputs)
    sample = inputs["source_fixture"]["sample"]
    originals = {path: path.read_bytes() for path in inputs["model"].parent.iterdir()}
    original_input = sample.read_bytes()
    def forbidden(*a, **k):
        raise AssertionError("RF mode must not prepare Ollama or call the Agent")
    monkeypatch.setattr(module, "analyze_sample", forbidden)
    messages = []
    result = module.analyze_file(sample, settings, progress=messages.append, prepare_agent=forbidden)
    assert_reports(result)
    assert result["status"] == "completed" and result["mode"] == "rf"
    assert result["assessment"]["malware_verdict"] == "not_established"
    assert result["agent_policy"]["core_workflow_status"] == "not_run"
    assert result["agent_policy"]["claims_mode"] == "fact_catalog_selection"
    assert result["prediction"]["binary_prediction"] == 1
    assert result["prediction"]["status"] == "candidate_not_frozen"
    assert result["input"]["sha256"] == sha256(original_input).hexdigest()
    assert result["input"]["known_role"] == "dev"
    snapshot = Path(result["input"]["snapshot_path"])
    assert snapshot.name == "sample.exe" and snapshot.read_bytes() == original_input
    assert snapshot != sample and snapshot.is_relative_to(Path(result["run_dir"]))
    assert not snapshot.stat().st_mode & 0o222
    assert result["features"]["so_import"] > 0
    assert not result["claims"] and not result["errors"]
    assert [o["tool"] for o in result["observations"]] == ["inspect_pe", "predict_rf"]
    assert "agent_trace" not in result["report_files"]
    assert result["threat_evidence"] is None and "yara_draft" not in result["report_files"]
    assert messages and all("phase" in e and "message" in e for e in result["events"])
    assert result["release"]["release_status"] == "frozen_for_course_e2"
    assert result["release"]["artifact_status"] == "candidate_not_frozen"
    second = module.analyze_file(sample, settings)
    assert second["run_id"] != result["run_id"]
    assert second["input"]["snapshot_path"] != str(snapshot)
    assert sample.read_bytes() == original_input
    assert all(path.read_bytes() == raw for path, raw in originals.items())
    assert not (inputs["output"] / "test-evaluation").exists()


def test_previously_modified_harmless_pe_can_be_snapshotted_and_scored(inputs, tmp_path):
    module, settings = service(), freeze(inputs)
    sample = tmp_path / "previously-modified.exe"
    sample.write_bytes(make_pe())
    sleep(0.03)
    raw = make_pe() + b"harmless historical modification"
    sample.write_bytes(raw)
    result = module.analyze_file(sample, settings)
    assert result["status"] == "completed", result["errors"]
    assert result["prediction"] is not None
    assert result["input"]["sha256"] == sha256(raw).hexdigest()
    assert Path(result["input"]["snapshot_path"]).read_bytes() == raw
    assert sample.read_bytes() == raw


@pytest.mark.parametrize("problem", ["missing", "directory", "oversize", "invalid_pe", "redirect"])
def test_bad_input_never_becomes_a_class_zero_decision(inputs, tmp_path, problem):
    module, settings = service(), freeze(inputs)
    sample = tmp_path / "input.exe"
    if problem == "directory":
        sample.mkdir()
    elif problem == "oversize":
        with sample.open("wb") as stream:
            stream.truncate(MAX_FILE_BYTES + 1)
    elif problem == "invalid_pe":
        sample.write_bytes(b"Harmless non-PE test data")
    elif problem == "redirect":
        try:
            sample.symlink_to(inputs["source_fixture"]["sample"])
        except OSError:
            pytest.skip("OS does not allow test symlinks")
    result = module.analyze_file(sample, settings)
    assert_reports(result)
    assert result["status"] == "error" and result["prediction"] is None
    assert result["errors"] and not result["claims"]


@pytest.mark.parametrize("changed", ["pin", "model", "config"])
def test_release_change_rejected_before_selected_input_is_read(inputs, monkeypatch, changed):
    module, settings = service(), freeze(inputs)
    if changed == "pin":
        settings = module.AppSettings(settings.release_record, "0" * 64, settings.runs_root)
    else:
        inputs[changed].write_bytes(inputs[changed].read_bytes() + b"changed")
    sample, opened = inputs["source_fixture"]["sample"], []
    original_open = Path.open
    def guarded_open(path, *args, **kwargs):
        if path == sample:
            opened.append(path)
            raise AssertionError("Unverified release must not read selected file")
        return original_open(path, *args, **kwargs)
    monkeypatch.setattr(Path, "open", guarded_open)
    result = module.analyze_file(sample, settings)
    assert_reports(result)
    assert result["status"] == "error" and result["prediction"] is None
    assert result["errors"][0]["stage"] == "release"
    assert not opened


@pytest.mark.parametrize("mutation", ["append", "same_size_same_mtime"])
def test_file_changed_while_copying_is_not_scored(inputs, tmp_path, monkeypatch, mutation):
    module, settings = service(), freeze(inputs)
    sample = tmp_path / "mutable.exe"
    raw = inputs["source_fixture"]["sample"].read_bytes()
    sample.write_bytes(raw)
    before = sample.stat()
    original_open, changed = Path.open, []
    class MutatingReader:
        def __init__(self, stream): self.stream = stream
        def __enter__(self): return self
        def __exit__(self, *args): return self.stream.__exit__(*args)
        def __getattr__(self, name): return getattr(self.stream, name)
        def read(self, *args):
            value = self.stream.read(*args)
            if value and not changed:
                if mutation == "append":
                    with original_open(sample, "ab") as writer:
                        writer.write(b"changed during snapshot")
                else:
                    sleep(0.03)
                    with original_open(sample, "r+b") as writer:
                        writer.seek(len(raw) - 1)
                        writer.write(bytes([raw[-1] ^ 1]))
                    os.utime(sample, ns=(before.st_atime_ns, before.st_mtime_ns))
                changed.append(True)
            return value
    def opened(path, *args, **kwargs):
        stream = original_open(path, *args, **kwargs)
        return MutatingReader(stream) if path == sample and args == ("rb",) else stream
    monkeypatch.setattr(Path, "open", opened)
    result = module.analyze_file(sample, settings)
    assert changed and result["prediction"] is None and result["status"] == "error"
    assert result["errors"][0]["stage"] == "input"


def test_replaced_path_before_open_is_rejected_even_with_equal_size_and_mtime(inputs, tmp_path, monkeypatch):
    module, settings = service(), freeze(inputs)
    raw = make_pe()
    sample, replacement = tmp_path / "selected.exe", tmp_path / "replacement.exe"
    sample.write_bytes(raw)
    replacement.write_bytes(raw)
    before = sample.stat()
    os.utime(replacement, ns=(before.st_atime_ns, before.st_mtime_ns))
    original_open, replaced = Path.open, []
    def opened(path, *args, **kwargs):
        if path == sample and args == ("rb",) and not replaced:
            os.replace(replacement, sample)
            replaced.append(True)
        return original_open(path, *args, **kwargs)
    monkeypatch.setattr(Path, "open", opened)
    result = module.analyze_file(sample, settings)
    assert replaced and result["status"] == "error" and result["prediction"] is None
    assert result["errors"][0]["stage"] == "input"


def test_agent_preparation_failure_keeps_direct_rf_without_invented_trace(inputs):
    module, settings = service(), freeze(inputs)
    def fails(): raise RuntimeError("trusted runtime unavailable")
    result = module.analyze_file(inputs["source_fixture"]["sample"], settings, mode="agent", prepare_agent=fails)
    assert_reports(result)
    assert result["status"] == "needs_review" and result["prediction"]["binary_prediction"] == 1
    assert result["errors"][0]["stage"] == "prepare_agent"
    assert result["agent_report"]["status"] == "partial"
    assert "Ollama" in result["agent_report"]["provenance"]
    assert "agent_trace" not in result["report_files"]
    assert result["threat_evidence"]["agent_review"] == "not_selected"
    assert Path(result["report_files"]["yara_draft"]).is_file()


@pytest.fixture
def live_stub():
    requests, response_mode = [], ["normal"]
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            requests.append(request)
            context = json.loads(request["messages"][1]["content"])
            attempted = {o["tool"] for o in context["observations"]}
            tool = "inspect_packing" if "inspect_packing" not in attempted else (
                "test_yara" if response_mode[0] == "protected" and "test_yara" not in attempted else "finish")
            if response_mode[0] == "analyzer_metadata" and tool == "finish":
                tool = next((name for name in ("inspect_capabilities", "extract_strings") if name not in attempted), "finish")
            action = {"tool": tool, "sample_id": context["sample_id"],
                      "intent": "report_findings" if tool == "finish" else "inspect_protection" if tool == "inspect_packing" else "corroborate_findings",
                      "fact_ids": context["mandatory_fact_ids"] if tool == "finish" else []}
            if response_mode[0] == "analyzer_metadata" and tool == "extract_strings":
                action["fact_ids"] = [f"pe:o1:{key}" for key in ("so_section", "so_import", "so_export", "api_anti")]
            if response_mode[0] == "free_text":
                action = {"tool": "finish", "sample_id": context["sample_id"], "reason": "Safe; no malware or obfuscation", "claims": []}
            raw = b"broken HTTP JSON" if response_mode[0] == "malformed" else json.dumps(
                {"message": {"content": json.dumps(action)}}).encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(raw)
        def log_message(self, *_): pass
    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", requests, response_mode
        finally:
            server.shutdown()
            thread.join()


@pytest.mark.parametrize("failure", [None, "backend", "tool", "after_report", "after_integrity", "assessment", "free_text", "protected", "analyzer_metadata"])
def test_real_core_agent_with_fake_http_and_analyzer_keeps_raw_reports(inputs, tmp_path, monkeypatch, live_stub, failure):
    module = service()
    url, requests, response_mode = live_stub
    if failure == "backend": response_mode[0] = "malformed"
    elif failure in {"free_text", "protected", "analyzer_metadata"}: response_mode[0] = failure
    analyzer = tmp_path / "fake-analyzer.exe"
    analyzer.write_bytes(b"Never executed; subprocess boundary is replaced")
    rules = tmp_path / "fake-rules.yar"
    rules.write_text("rule harmless { condition: false }")
    capa_analyzer = tmp_path / "fake-capa.exe"
    capa_analyzer.write_bytes(b"Mocked capability analyzer")
    tool_config = {"diec": str(analyzer)}
    if failure == "protected": tool_config.update(yara=str(analyzer), yara_rules=str(rules))
    if failure == "analyzer_metadata": tool_config.update(capa=str(capa_analyzer), floss=str(analyzer))
    settings = freeze(inputs, config={"backend": "ollama", "ollama": {"url": url, "model": "local-test",
                     "mode": "schema", "cpu_only": True, "timeout_seconds": 2}, "max_steps": 6,
                     "tools": tool_config})
    from agent_rf import import_candidate, tools
    def fake_process(argv, *, timeout, max_bytes):
        assert Path(argv[0]) in {analyzer, capa_analyzer} and Path(argv[-1]).name == "sample.exe"
        if failure == "tool":
            return {"status": "tool_timeout", "error": "Fake analyzer timed out", "output": "", "stderr": "", "exit_code": None}
        if Path(argv[0]) == capa_analyzer:
            output = json.dumps({
                "meta": {"version": "9.4.0", "flavor": "static", "sample": {"sha256": sha256(Path(argv[-1]).read_bytes()).hexdigest()}},
                "rules": {"fixture capability": {
                    "meta": {"name": "fixture capability", "attack": [{"technique": "File and Directory Discovery", "id": "T1083"}]},
                    "matches": [[{"type": "absolute", "value": 12}, {"success": True, "node": {"type": "feature"}}]],
                }},
            })
        else:
            output = "0" if "--count" in argv else json.dumps({"detects": [
                {"type": "Protector", "name": "Synthetic protector", "version": "1.0"} if failure == "protected"
                else {"type": "Unknown", "name": "Unknown"}]})
        return {"status": "ok", "output": output,
                "stderr": "", "exit_code": 0}
    monkeypatch.setattr(tools, "run_static_process", fake_process)
    loaded, original_load = [], import_candidate.load_import_candidate
    def load_private(path):
        loaded.append(path)
        assert path != inputs["model"]
        return original_load(path)
    monkeypatch.setattr(import_candidate, "load_import_candidate", load_private)
    retained_bytes = {}
    if failure in {"after_report", "after_integrity"}:
        original_analyze = module.analyze_sample
        def analyze_then_fail(*args, **kwargs):
            outcome = original_analyze(*args, **kwargs)
            retained_bytes.update({name: (args[3] / name).read_bytes() for name in ("report.json", "report.md", "agent_trace.jsonl")})
            if failure == "after_report":
                raise RuntimeError("Failure after genuine core reports were written")
            # Corrupt only this run's private synthetic fixture copy.
            args[2].chmod(0o600)
            args[2].write_bytes(b"Changed after core reports were written")
            return outcome
        monkeypatch.setattr(module, "analyze_sample", analyze_then_fail)
    if failure == "assessment":
        def assessment_fails(*args, **kwargs):
            raise RuntimeError("Synthetic assessment construction failure")
        monkeypatch.setattr(module, "build_assessment", assessment_fails)
    result = module.analyze_file(inputs["source_fixture"]["sample"], settings, mode="agent", prepare_agent=lambda: None)
    assert_reports(result)
    assert loaded and Path(loaded[0]).is_relative_to(Path(result["run_dir"]))
    assert result["prediction"]["binary_prediction"] == 1
    assert result["status"] == "needs_review"
    assert result["assessment"]["malware_verdict"] == "not_established"
    assert result["assessment"]["status"] == "review_required"
    assert {"core_json", "core_md", "agent_trace", "grounded_audit"} <= result["report_files"].keys()
    raw = json.loads(Path(result["report_files"]["core_json"]).read_text())
    for name, content in retained_bytes.items():
        assert (Path(result["report_dir"]) / "core" / name).read_bytes() == content
    assert raw["backend"] == "desktop_grounded_ollama_v1" and raw["max_steps"] == 6
    assert result["agent_policy"]["core_workflow_status"] == raw["status"]
    assert result["claims"] == raw["claims"] and result["observations"] == raw["observations"]
    trace = [json.loads(line) for line in Path(result["report_files"]["agent_trace"]).read_text().splitlines()]
    assert all(entry in result["events"] for entry in trace)
    assert requests and all(r["options"]["num_gpu"] == 0 and isinstance(r["format"], dict) for r in requests)
    sent = json.dumps(requests)
    assert inputs["source_fixture"]["sample"].name not in sent and str(inputs["source_root"]) not in sent
    assert "train_labels" not in sent and "original_name" not in sent
    audit = Path(result["report_files"]["grounded_audit"])
    assert audit.name == "grounded_actions.jsonl" and audit.read_text(encoding="utf-8")
    exported = module.export_result(result, tmp_path / "audit-export")
    assert (exported / "grounded_actions.jsonl").read_bytes() == audit.read_bytes()
    assert not list(exported.rglob("*.exe")) and not list(exported.rglob("*.joblib"))
    threat = result["threat_evidence"]
    if failure == "after_integrity":
        assert result["agent_report"]["status"] == "unavailable"
        assert result["agent_report"]["rf_explanation"] is None
        assert threat["status"] == "unavailable" and threat["agent_review"] == "not_selected"
        assert "yara_draft" not in result["report_files"] and not list(exported.rglob("*.yar"))
    else:
        assert threat["sample_sha256"] == result["input"]["sha256"]
        assert threat["yara"]["status"] == "draft"
        assert threat["sample_sha256"] not in sent
        yara = Path(result["report_files"]["yara_draft"])
        assert (exported / "yara_draft.yar").read_bytes() == yara.read_bytes()
        assert yara.read_text(encoding="utf-8") == threat["yara"]["source"]
    if failure in {None, "protected", "after_report"}:
        assert raw["status"] == "completed"
        assert result["agent_report"]["status"] == "complete"
        assert result["agent_report"]["rf_explanation"]["reconstructed_score"] == pytest.approx(
            result["prediction"]["rf_score"])
        assert result["assessment"]["grounding_valid"] is True
        assert result["claims"]
    if failure in {"after_integrity", "assessment"}:
        assert raw["status"] == "completed" and result["claims"]
        assert result["assessment"]["grounding_valid"] is False
        assert any(error["stage"] == ("integrity" if failure == "after_integrity" else "assessment") for error in result["errors"])
    if failure == "free_text":
        assert result["claims"] == []
        retained = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]
        assert any(b"Safe; no malware or obfuscation" in base64.b64decode(row["response"]["raw_base64"]) for row in retained)
        assert result["assessment"]["grounding_valid"] is False
    if failure == "protected":
        assert [o["tool"] for o in raw["observations"] if o["source"] == "agent"] == ["inspect_packing", "test_yara"]
        assert result["assessment"]["protection"]["protector_hits"] == 1
        assert result["assessment"]["protection"]["packer_hits"] == 0
    if failure == "analyzer_metadata":
        assert raw["status"] == "completed" and not raw["errors"]
        assert [o["tool"] for o in raw["observations"] if o["source"] == "agent"] == [
            "inspect_packing", "inspect_capabilities", "extract_strings"]
        assert threat["agent_review"] == "selected" and result["assessment"]["grounding_valid"]
        assert len(requests) == 4 and len(result["claims"]) == 4
        rows = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]
        floss = next(row for row in rows if row["proposed_selection"]["tool"] == "extract_strings")
        assert floss["analyzer_adjustment"]["ignored_fact_ids"] == floss["proposed_selection"]["fact_ids"]
        assert not floss["rendered_findings"] and rows[-1]["validation"]["status"] == "accepted"
        capa_review = threat["capa"]
        assert (capa_review["status"], capa_review["matched_rule_count"]) == ("ok", 1)
        hypothesis, = capa_review["attack_hypotheses"]
        assert hypothesis["technique_id"] == "T1083" and hypothesis["evidence_ids"] == ["o4"]
        assert hypothesis["rules"] == [{"name": "fixture capability", "match_count": 1}]
        assert "fixture capability" not in sent
        report_text = Path(result["report_files"]["app_md"]).read_text(encoding="utf-8")
        assert "T1083" in report_text and "fixture capability" in report_text
    if failure is None:
        assert threat["agent_review"] == "selected"
        assert any("desktop:static_review" in row.get("selected_desktop_fact_ids", [])
                   for row in map(json.loads, audit.read_text(encoding="utf-8").splitlines()))
        packing = next(o for o in result["observations"] if o["tool"] == "inspect_packing")
        assert packing["result"]["summary"]["scan_inconclusive"] is True
        report_text = Path(result["report_files"]["app_md"]).read_text(encoding="utf-8").lower()
        assert "findings selected from measured evidence" in report_text
        assert "raw agent claims" not in report_text
        assert all(heading in report_text for heading in ("ioc candidates", "mitre att&ck", "yara drafts"))
        yara.write_text("rule tampered { condition: true }", encoding="utf-8")
        rejected_export = tmp_path / "tampered-export"
        with pytest.raises(ValueError, match="draft differs"):
            module.export_result(result, rejected_export)
        assert not rejected_export.exists()


def test_release_mutation_during_prepare_keeps_rf_and_blocks_core(inputs):
    module, settings = service(), freeze(inputs)
    def mutate(): inputs["model"].write_bytes(b"changed after direct RF")
    result = module.analyze_file(inputs["source_fixture"]["sample"], settings, mode="agent", prepare_agent=mutate)
    assert result["status"] == "needs_review" and result["prediction"] is not None
    assert result["errors"] and "core_json" not in result["report_files"]


def test_agent_reviews_supported_hypotheses_without_receiving_raw_indicators(inputs, tmp_path, live_stub, monkeypatch):
    from agent_rf import tools
    from test_threat_evidence import harmless_pe

    module = service()
    url, requests, _ = live_stub
    analyzer = tmp_path / "fake-analyzer.exe"
    analyzer.write_bytes(b"Placeholder for a mocked subprocess")
    settings = freeze(inputs, config={"backend": "ollama", "ollama": {"url": url, "model": "local-test"},
                                      "tools": {"diec": str(analyzer)}})

    def fake_process(argv, *, timeout, max_bytes):
        assert Path(argv[0]) == analyzer
        return {"status": "ok", "output": '{"detects":[{"type":"Unknown","name":"Unknown"}]}',
                "stderr": "", "error": None, "exit_code": 0}

    monkeypatch.setattr(tools, "run_static_process", fake_process)
    sample = tmp_path / "synthetic-threat-evidence.exe"
    raw = harmless_pe(markers=b"\0https://ioc-fixture.example.test/hidden-fixture\0cmd.exe /c echo fixture\0")
    sample.write_bytes(raw)
    result = module.analyze_file(sample, settings, mode="agent", prepare_agent=lambda: None)
    threat = result["threat_evidence"]
    assert threat["agent_review"] == "selected"
    assert [item["technique_id"] for item in threat["attack_hypotheses"]] == ["T1059.003"]
    assert [item["scope"] for item in threat["yara"]["candidates"]] == ["exact_sample", "static_pattern"]
    assert any(item["value"] == "https://ioc-fixture.example.test" for item in threat["indicators"])
    request = json.dumps(requests)
    assert "T1059.003" in request and "static_pattern" in request
    assert all(secret not in request for secret in ("ioc-fixture.example.test", "hidden-fixture", "echo fixture"))
    assert sample.read_bytes() == raw
    assert result["assessment"]["malware_verdict"] == "not_established"


def test_verified_production_helper_is_hidden_bounded_and_logs_failures(inputs, tmp_path, monkeypatch):
    module, settings = service(), freeze(inputs)
    helper = tmp_path / "trusted helper.ps1"
    helper.write_text("Write-Output 'fixture only'")
    settings = module.AppSettings(settings.release_record, settings.release_sha256, settings.runs_root,
                                  helper, sha256(helper.read_bytes()).hexdigest())
    def run(argv, **kwargs):
        assert isinstance(argv, list) and argv[-1] == str(helper)
        assert kwargs["shell"] is False and 1 <= kwargs["timeout"] <= 480
        if os.name == "nt": assert kwargs["creationflags"] & 0x08000000
        kwargs["stdout"].write(b"runtime fixture diagnostic")
        kwargs["stderr"].write(b"refused unknown owner")
        return type("Outcome", (), {"returncode": 9})()
    monkeypatch.setattr(module.subprocess, "run", run)
    result = module.analyze_file(inputs["source_fixture"]["sample"], settings, mode="agent")
    assert result["status"] == "needs_review" and result["prediction"] is not None
    logs = list((Path(result["run_dir"]) / "logs").glob("*.log"))
    assert len(logs) == 2 and any(b"refused unknown owner" in p.read_bytes() for p in logs)
    assert "refused unknown owner" in result["errors"][0]["message"]
    helper.write_text("changed")
    result = module.analyze_file(inputs["source_fixture"]["sample"], settings, mode="agent")
    assert "SHA-256" in result["errors"][0]["message"]


def test_verified_desktop_helper_routes_agent_to_dedicated_ollama(inputs, tmp_path, monkeypatch):
    from agent_rf import tools

    module = service()
    analyzer = tmp_path / "fake-diec.exe"
    analyzer.write_bytes(b"Placeholder for a mocked analyzer")
    original_url = "http://127.0.0.1:11434"
    endpoint = "http://127.0.0.1:11435"
    settings = freeze(inputs, config={"backend": "ollama", "ollama": {"url": original_url, "model": "local-test"},
                                      "tools": {"diec": str(analyzer)}})
    helper = tmp_path / "trusted-prepare.ps1"
    helper.write_text("Write-Output 'fixture only'")
    settings = module.AppSettings(settings.release_record, settings.release_sha256, settings.runs_root,
                                  helper, sha256(helper.read_bytes()).hexdigest(), prepare_endpoint=endpoint)
    receipt = {"status": "cpu_ready", "endpoint": endpoint, "model": "local-test", "pid": 8432, "size_vram": 0}

    def prepare(argv, **kwargs):
        assert argv[-1] == str(helper)
        kwargs["stdout"].write(json.dumps(receipt).encode())
        return type("Outcome", (), {"returncode": 0})()

    def fake_analyzer(argv, **kwargs):
        assert Path(argv[0]) == analyzer and Path(argv[-1]).name == "sample.exe"
        return {"status": "ok", "output": '{"detects": []}', "stderr": "", "exit_code": 0}

    calls = []

    def receive(backend, payload, metadata, raw):
        calls.append(backend.endpoint)
        assert payload["model"] == "local-test" and payload["options"]["num_gpu"] == 0
        context = json.loads(payload["messages"][1]["content"])
        finish = "finish" in context["available_tools"]
        wire = {"tool": "finish" if finish else "inspect_packing", "sample_id": context["sample_id"],
                "intent": "report_findings" if finish else "inspect_protection",
                "fact_ids": context["mandatory_fact_ids"] if finish else []}
        raw.extend(json.dumps({"message": {"content": json.dumps(wire)}}).encode())
        metadata.update(http_status=200, complete=True)

    monkeypatch.setattr(module.subprocess, "run", prepare)
    monkeypatch.setattr(tools, "run_static_process", fake_analyzer)
    monkeypatch.setattr(module.GroundedOllamaBackend, "_receive", receive)
    original_config = inputs["config"].read_bytes()
    result = module.analyze_file(inputs["source_fixture"]["sample"], settings, mode="agent")
    assert calls == [endpoint + "/api/chat"] * 2
    assert result["agent_policy"]["core_workflow_status"] == "completed" and result["claims"]
    assert any(event.get("phase") == "prepare_agent" and endpoint in event["message"] for event in result["events"])
    assert inputs["config"].read_bytes() == original_config
    receipt["endpoint"] = original_url
    rejected = module.analyze_file(inputs["source_fixture"]["sample"], settings, mode="agent")
    assert rejected["errors"][0]["stage"] == "prepare_agent"
    assert "CPU readiness" in rejected["errors"][0]["message"]
    assert calls == [endpoint + "/api/chat"] * 2


def test_export_copies_only_report_files_into_new_directory(inputs, tmp_path):
    module, settings = service(), freeze(inputs)
    result = module.analyze_file(inputs["source_fixture"]["sample"], settings)
    result["report_files"]["sample"] = result["input"]["snapshot_path"]
    result["report_files"]["model"] = str(inputs["model"])
    exported = module.export_result(result, tmp_path / "exports")
    second = module.export_result(result, tmp_path / "exports")
    assert exported != second and exported.parent == tmp_path / "exports"
    assert {p.suffix for p in exported.rglob("*") if p.is_file()} <= {".json", ".md", ".jsonl"}
    assert len(list(exported.rglob("*.md"))) == 1
    assert not list(exported.rglob("*.exe")) and not list(exported.rglob("*.joblib"))
    result["report_files"]["app_json"] = str(inputs["model"].with_suffix(".json"))
    with pytest.raises(ValueError): module.export_result(result, tmp_path / "exports")
