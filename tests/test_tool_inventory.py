"""Inventory and rejected proposals use harmless bytes and fake processes only."""

import json
import os
from copy import deepcopy

import pytest

from agent_rf.agent import analyze_sample
from agent_rf.backends import FixtureBackend
from agent_rf.features import SCHEMA_VERSION
from agent_rf.tools import StaticTools
from helpers import make_pe
from test_agent import ScriptedBackend


class LiveBackend(ScriptedBackend):
    requires_external_review = True

    def __init__(self, *actions):
        super().__init__(*actions)
        self.calls = 0
        self.available = None

    def set_available_tools(self, names):
        self.available = list(names)
        # A backend cannot change the controller's inventory.
        names.clear()

    def next_action(self, sample_id, observations):
        self.calls += 1
        return super().next_action(sample_id, observations)


@pytest.fixture
def case(tmp_path, monkeypatch):
    from agent_rf import model

    sample = tmp_path / "harmless-fixture.exe"
    sample.write_bytes(make_pe())
    artifact = tmp_path / "never-loaded.joblib"
    artifact.write_bytes(b"fake model; never deserialized")
    executable = tmp_path / "fake-analyzer.exe"
    executable.write_bytes(b"never executed")
    rules = tmp_path / "fixture.yar"
    rules.write_text("fixture rules; never executed", encoding="utf-8")
    prediction = {"model_id": "fixture-rf", "domain": "course_lab", "schema_version": SCHEMA_VERSION,
                  "rf_score": .9, "binary_prediction": 1}
    monkeypatch.setattr(model, "load_model", lambda path: {"fixture": True})
    monkeypatch.setattr(model, "predict", lambda bundle, features: deepcopy(prediction))

    def run(backend, config=None, **kwargs):
        output = tmp_path / "report"
        report = analyze_sample(sample, tmp_path, artifact, output, backend=backend,
                                tool_config=config, **kwargs)
        assert json.loads((output / "report.json").read_text(encoding="utf-8")) == report
        trace = [json.loads(line) for line in (output / "agent_trace.jsonl").read_text(encoding="utf-8").splitlines()]
        return report, trace, (output / "report.md").read_text(encoding="utf-8")

    return sample, artifact, executable, rules, prediction, run


@pytest.mark.parametrize("yara,rules,expected", [
    (False, False, []), (True, False, []), (False, True, []), (True, True, ["test_yara"]),
])
def test_yara_inventory_requires_both_executable_and_rules(case, monkeypatch, yara, rules, expected):
    from agent_rf import tools

    sample, artifact, executable, rule_file, _, _ = case
    monkeypatch.setattr(tools, "run_static_process", lambda *args, **kwargs: pytest.fail("inventory executed a process"))
    config = {"yara": str(executable) if yara else None, "yara_rules": str(rule_file) if rules else None}
    assert StaticTools(sample, artifact, "course_lab", config).available_external_tools() == expected


@pytest.mark.parametrize("invalid", ["missing", "relative", "directory", "sample", "rules_missing"])
def test_inventory_excludes_unusable_files(case, tmp_path, invalid):
    sample, artifact, executable, rules, _, _ = case
    path = {"missing": tmp_path / "missing.exe", "relative": "relative.exe", "directory": tmp_path,
            "sample": sample, "rules_missing": executable}[invalid]
    config = {"diec": str(path), "yara": str(path), "yara_rules": str(rules)}
    expected = ["inspect_packing", "test_yara"]
    if invalid == "rules_missing":
        config["yara_rules"] = str(tmp_path / "missing.yar")
        expected = ["inspect_packing"]
    else:
        expected = []
    assert StaticTools(sample, artifact, "course_lab", config).available_external_tools() == expected


@pytest.mark.skipif(os.name != "nt", reason="Windows executable suffix policy")
@pytest.mark.parametrize("suffix", [".cmd", ".bat", ".ps1", ".com"])
def test_inventory_excludes_windows_non_exe_analyzers(case, tmp_path, suffix):
    sample, artifact, _, _, _, _ = case
    analyzer = tmp_path / ("analyzer" + suffix)
    analyzer.touch()
    assert StaticTools(sample, artifact, "course_lab", {"capa": str(analyzer)}).available_external_tools() == []


def test_configured_names_reach_backend_and_report_without_paths(case, monkeypatch):
    from agent_rf import tools

    _, _, executable, _, prediction, run = case
    monkeypatch.setattr(tools, "run_static_process", lambda *args, **kwargs: {
        "status": "ok", "exit_code": 0, "output": '{"detects":[]}', "stderr": "",
    })
    backend = LiveBackend(("inspect_packing", {}), ("finish", {"claims": []}))
    report, _, _ = run(backend, {"diec": str(executable), "yara": None, "yara_rules": None})
    assert backend.available == ["inspect_packing"]
    assert report["tool_availability"] == {
        "available_external_tools": ["inspect_packing"], "meaning": "configured_files_present_not_success",
    }
    assert str(executable) not in json.dumps(report["tool_availability"])
    assert report["status"] == "completed"
    assert report["prediction"] == prediction
    assert report["rejected_claims"] == []
    assert report["review_policy"] == {
        "require_external_tool": True, "external_attempts": ["inspect_packing"], "satisfied": True,
    }


def test_no_external_inventory_keeps_review_without_calling_backend(case):
    _, _, _, _, prediction, run = case
    backend = LiveBackend(("finish", {"claims": []}))
    report, trace, _ = run(backend, {"yara": None, "yara_rules": None})
    assert backend.available == []
    assert backend.calls == 0
    assert report["status"] == "needs_review"
    assert report["claims"] == []
    assert report["errors"][-1]["status"] == "no_external_tools_available"
    assert report["prediction"] == prediction
    assert [entry["tool"] for entry in report["observations"]] == ["inspect_pe", "predict_rf"]
    assert not any(entry["event"] == "action" for entry in trace)
    assert report["review_policy"] == {"require_external_tool": True, "external_attempts": [], "satisfied": False}


def test_controller_refuses_forged_unavailable_tool_before_execution(case, monkeypatch):
    from agent_rf import tools

    _, _, executable, _, prediction, run = case
    monkeypatch.setattr(tools, "run_static_process", lambda *args, **kwargs: pytest.fail("unavailable tool executed"))
    backend = LiveBackend(("test_yara", {}), ("finish", {"claims": []}))
    report, _, _ = run(backend, {"diec": str(executable)})
    assert backend.calls == 1
    assert report["status"] == "needs_review"
    assert report["errors"][-1]["status"] == "unavailable_tool"
    assert report["review_policy"]["external_attempts"] == []
    assert len(report["observations"]) == 2
    assert report["prediction"] == prediction


def test_tool_vanishing_after_inventory_is_attempted_and_stays_review(case, monkeypatch):
    from agent_rf import tools

    _, _, executable, _, prediction, run = case
    monkeypatch.setattr(tools, "run_static_process", lambda *args, **kwargs: pytest.fail("missing analyzer executed"))

    class VanishingBackend(LiveBackend):
        def next_action(self, sample_id, observations):
            if self.calls == 0:
                executable.unlink()
            return super().next_action(sample_id, observations)

    backend = VanishingBackend(("inspect_packing", {}), ("finish", {"claims": []}))
    report, _, _ = run(backend, {"diec": str(executable)})
    assert report["tool_availability"]["available_external_tools"] == ["inspect_packing"]
    assert report["errors"] == [{"status": "missing_tool", "message":
        "Configure an absolute local path for diec and any required rules", "observation_id": "o3"}]
    assert report["review_policy"] == {"require_external_tool": True,
        "external_attempts": ["inspect_packing"], "satisfied": True}
    assert report["status"] == "needs_review"
    assert report["prediction"] == prediction
    assert backend.calls == 2


def test_rejected_finish_preserves_proposal_separately_from_accepted_claims(case):
    _, _, _, _, prediction, run = case
    claim = {"text": "YARA reported no matching rules.", "evidence_ids": ["o3:yara_matches"]}
    report, trace, markdown = run(ScriptedBackend(("test_yara", {}), ("finish", {"claims": [claim]})))
    assert report["status"] == "needs_review"
    assert report["claims"] == []
    assert report["prediction"] == prediction
    rejected = report["rejected_claims"][0]
    assert rejected["step"] == 2
    assert "registered evidence" in rejected["reason"]
    assert rejected["claims"][0]["text"] == claim["text"]
    assert rejected["claims"][0]["evidence_ids"] == claim["evidence_ids"]
    assert rejected["malformed"] is False and rejected["truncated"] is False
    assert next(event for event in trace if event["event"] == "rejected_finish")["claims"] == rejected["claims"]
    assert claim["text"] not in markdown
    assert "No claims were accepted." in markdown


@pytest.mark.parametrize("claims", [
    {"unbounded": "z" * 10000},
    [None, {"text": {"nested": "never serialize"}, "evidence_ids": [None, {"nested": "never serialize"}]}],
    [{"text": "x\x00\n" * 1000, "evidence_ids": ["r\x00\n" * 1000] * 20, "unknown": "never serialize"}] * 20,
])
def test_rejected_finish_audit_bounds_and_sanitizes_malformed_claims(case, claims):
    *_, run = case
    report, trace, _ = run(ScriptedBackend(("finish", {"claims": claims})))
    assert report["claims"] == []
    assert report["errors"][-1]["status"] == "invalid_evidence"
    audit = report["rejected_claims"][0]
    assert audit["malformed"] is True
    assert len(audit["claims"]) <= 6
    for claim in audit["claims"]:
        assert len(claim["text"]) <= 320
        assert len(claim["evidence_ids"]) <= 6
        assert all(isinstance(ref, str) and len(ref) <= 120 for ref in claim["evidence_ids"])
        assert all(char.isprintable() for char in claim["text"] + "".join(claim["evidence_ids"]))
    serialized = json.dumps(audit)
    assert "never serialize" not in serialized
    assert len(serialized) < 12000
    assert any(event["event"] == "rejected_finish" for event in trace)
    if isinstance(claims, list) and len(claims) > 6:
        assert audit["truncated"] is True


def test_fixture_without_external_tools_keeps_legacy_behavior(case):
    *_, prediction, run = case
    report, _, _ = run(FixtureBackend())
    assert report["status"] == "completed"
    assert report["prediction"] == prediction
    assert report["review_policy"] == {"require_external_tool": False, "external_attempts": [], "satisfied": True}
