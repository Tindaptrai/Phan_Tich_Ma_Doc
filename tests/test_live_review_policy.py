"""Live review policy uses harmless PE bytes, fake analyzers, and fake HTTP only."""

import json
import sys
from copy import deepcopy

import pytest

from agent_rf.agent import analyze_sample
from agent_rf.backends import FixtureBackend, OllamaBackend
from agent_rf.features import SCHEMA_VERSION
from helpers import make_pe
from test_agent import ScriptedBackend
from test_backends import local_chat


EXTERNAL = {"inspect_packing", "extract_strings", "inspect_capabilities", "test_yara"}


class LiveScriptedBackend(ScriptedBackend):
    requires_external_review = True

    def __init__(self, *actions):
        super().__init__(*actions)
        self.calls = 0

    def next_action(self, sample_id, observations):
        self.calls += 1
        return super().next_action(sample_id, observations)


@pytest.fixture
def analysis_case(tmp_path, monkeypatch):
    from agent_rf import model
    from agent_rf import tools

    sample = tmp_path / "harmless-fixture.exe"
    sample.write_bytes(make_pe())
    artifact = tmp_path / "fake-predictor.joblib"
    artifact.write_bytes(b"fixture only; never deserialized")
    prediction = {"model_id": "fixture-rf", "domain": "course_lab", "schema_version": SCHEMA_VERSION,
                  "rf_score": .9, "binary_prediction": 1}
    monkeypatch.setattr(model, "load_model", lambda path: {"fixture": True})
    monkeypatch.setattr(model, "predict", lambda bundle, features: deepcopy(prediction))
    analyzer = tmp_path / "fake-analyzer.exe"
    analyzer.write_bytes(b"fixture only; never executed")
    rules = tmp_path / "fixture.yar"
    rules.touch()
    configured = {name: str(analyzer) for name in ("diec", "floss", "capa", "yara")}
    configured["yara_rules"] = str(rules)
    monkeypatch.setattr(tools, "run_static_process", lambda *args, **kwargs: {
        "status": "tool_error", "error": "Fixture analyzer launch failed",
    })
    output = tmp_path / "reports"

    def run(backend, **kwargs):
        kwargs.setdefault("tool_config", configured)
        report = analyze_sample(sample, tmp_path, artifact, output, backend=backend, **kwargs)
        assert json.loads((output / "report.json").read_text(encoding="utf-8")) == report
        trace = [json.loads(line) for line in (output / "agent_trace.jsonl").read_text(encoding="utf-8").splitlines()]
        return report, trace, (output / "report.md").read_text(encoding="utf-8")

    return run, prediction


def test_live_early_finish_is_rejected_without_implicit_tool_or_retry(analysis_case):
    run, prediction = analysis_case
    backend = LiveScriptedBackend(("finish", {"claims": []}))
    report, trace, _ = run(backend)

    assert OllamaBackend.requires_external_review is True
    assert report["status"] == "needs_review"
    assert report["claims"] == []
    assert report["errors"][-1]["status"] == "external_review_required"
    assert backend.calls == 1
    assert [entry["tool"] for entry in report["observations"]] == ["inspect_pe", "predict_rf"]
    assert report["max_steps"] == 6
    assert report["prediction"] == prediction
    assert report["review_policy"] == {
        "require_external_tool": True, "external_attempts": [], "satisfied": False,
    }
    assert trace[0]["review_policy"] == report["review_policy"]
    assert trace[-1]["review_policy"] == report["review_policy"]


@pytest.mark.parametrize("tool,raw", [
    ("inspect_packing", '{"detects":[]}'),
    ("extract_strings", '{"strings":[]}'),
    ("inspect_capabilities", '{"rules":{}}'),
    ("test_yara", "0\n"),
])
def test_model_selected_external_tool_allows_finish_and_preserves_initial_trace(
    analysis_case, tmp_path, monkeypatch, tool, raw,
):
    from agent_rf import tools

    def fake_process(argv, *, timeout, max_bytes):
        assert argv[0] == sys.executable
        assert argv[-1] == str(tmp_path / "harmless-fixture.exe")
        return {"status": "ok", "exit_code": 0, "output": raw, "stderr": ""}

    monkeypatch.setattr(tools, "run_static_process", fake_process)
    rules = tmp_path / "fixture.yar"
    rules.touch()
    config = {name: sys.executable for name in ("diec", "floss", "capa", "yara")}
    config["yara_rules"] = str(rules)
    run, prediction = analysis_case
    backend = LiveScriptedBackend((tool, {}), ("finish", {"claims": []}))
    report, trace, _ = run(backend, tool_config=config)

    assert report["status"] == "completed"
    assert report["errors"] == []
    assert backend.calls == 2
    assert [entry["tool"] for entry in report["observations"] if entry["source"] == "agent"] == [tool]
    assert report["prediction"] == prediction
    assert report["review_policy"] == {
        "require_external_tool": True, "external_attempts": [tool], "satisfied": True,
    }
    assert trace[0]["review_policy"] == {
        "require_external_tool": True, "external_attempts": [], "satisfied": False,
    }
    assert trace[-1]["review_policy"] == report["review_policy"]


def test_failed_external_attempt_allows_finish_but_keeps_review_status(analysis_case):
    run, prediction = analysis_case
    claim = {"text": "The RF returned its measured score.", "evidence_ids": ["o2"]}
    backend = LiveScriptedBackend(("test_yara", {}), ("finish", {"claims": [claim]}))
    report, _, _ = run(backend)

    assert report["status"] == "needs_review"
    assert report["claims"] == [claim]
    assert [error["status"] for error in report["errors"]] == ["tool_error"]
    assert report["review_policy"] == {
        "require_external_tool": True, "external_attempts": ["test_yara"], "satisfied": True,
    }
    assert report["prediction"] == prediction
    assert backend.calls == 2


def test_cached_pe_and_rf_requests_do_not_satisfy_live_review(analysis_case):
    run, _ = analysis_case
    backend = LiveScriptedBackend(("inspect_pe", {}), ("predict_rf", {}), ("finish", {"claims": []}))
    report, _, _ = run(backend)

    assert backend.calls == 3
    assert report["status"] == "needs_review"
    assert report["errors"][-1]["status"] == "external_review_required"
    assert report["review_policy"]["external_attempts"] == []
    assert report["review_policy"]["satisfied"] is False


def test_external_attempt_does_not_extend_the_action_budget(analysis_case):
    run, _ = analysis_case
    backend = LiveScriptedBackend(("test_yara", {}), ("finish", {"claims": []}))
    report, _, _ = run(backend, max_steps=1)

    assert backend.calls == 1
    assert report["max_steps"] == 1
    assert report["status"] == "needs_review"
    assert report["errors"][-1]["status"] == "budget_exhausted"
    assert report["claims"] == []
    assert report["review_policy"]["satisfied"] is True


def test_unverified_model_claim_is_labeled_without_rewriting_rf_or_claim(analysis_case):
    run, prediction = analysis_case
    claim = {"text": "RF score 0.9 indicates high likelihood of being malicious.", "evidence_ids": ["o2"]}

    class MutatingBackend(LiveScriptedBackend):
        def next_action(self, sample_id, observations):
            observations[1]["prediction"].update(rf_score=0, binary_prediction=0)
            return super().next_action(sample_id, observations)

    report, _, markdown = run(MutatingBackend(("test_yara", {}), ("finish", {"claims": [claim]})))

    assert report["claims"] == [claim]
    assert report["prediction"] == prediction
    assert report["evidence"]["o2"] == prediction
    assert report["observations"][1]["result"]["prediction"] == prediction
    assert "## Model interpretations" in markdown
    assert "not independently verified" in markdown
    assert "high score does not confirm" in markdown
    assert "- Score: 0.900000" in markdown
    assert claim["text"] in markdown


@pytest.mark.parametrize("backend", [FixtureBackend(), ScriptedBackend(("finish", {"claims": []}))])
def test_fixture_and_backends_without_live_flag_keep_existing_finish_behavior(analysis_case, backend):
    run, prediction = analysis_case
    report, _, _ = run(backend)

    assert report["status"] == "completed"
    assert report["errors"] == []
    assert report["prediction"] == prediction
    assert report["review_policy"] == {
        "require_external_tool": False, "external_attempts": [], "satisfied": True,
    }


def observation(tool, source, status="ok"):
    return {"id": "fixture", "tool": tool, "source": source, "status": status, "evidence_ids": []}


BASELINE = [observation("inspect_pe", "baseline"), observation("predict_rf", "baseline")]


@pytest.mark.parametrize("mode", ["tools", "json"])
@pytest.mark.parametrize("observations,allowed", [
    ([], EXTERNAL | {"inspect_pe", "predict_rf", "finish"}),
    (BASELINE, EXTERNAL),
    (BASELINE + [observation("inspect_packing", "baseline")], EXTERNAL),
    (BASELINE + [observation("inspect_pe", "agent"), observation("predict_rf", "agent")], EXTERNAL),
    (BASELINE + [observation("test_yara", "agent", "missing_tool")],
     {"inspect_packing", "extract_strings", "inspect_capabilities", "finish"}),
    (BASELINE + [observation("inspect_packing", "baseline"), observation("test_yara", "agent")],
     {"inspect_packing", "extract_strings", "inspect_capabilities", "finish"}),
    (BASELINE + [observation(tool, "agent") for tool in sorted(EXTERNAL)], {"finish"}),
])
def test_native_and_json_advertise_only_source_aware_review_choices(local_chat, mode, observations, allowed):
    url, replies, requests = local_chat
    chosen = "inspect_capabilities" if "inspect_capabilities" in allowed else "finish"
    arguments = {"sample_id": "s-policy"}
    if chosen == "finish":
        arguments["claims"] = []
    action = {"tool": chosen, "arguments": arguments, "reason": "A fixture-selected action."}
    if mode == "tools":
        message = {"tool_calls": [{"function": {
            "name": chosen, "arguments": {**arguments, "reason": action["reason"]},
        }}]}
    else:
        message = {"content": json.dumps(action)}
    replies.append(json.dumps({"message": message}).encode())

    assert OllamaBackend(url, "fake-http-only", mode=mode, timeout=2).next_action("s-policy", observations) == action

    payload = requests[0][1]
    instructions = payload["messages"][0]["content"]
    if mode == "tools":
        advertised = {tool["function"]["name"] for tool in payload["tools"]}
    else:
        advertised = set(instructions.split("Available tools: ", 1)[1].split(".", 1)[0].split(", "))
    assert advertised == allowed
    assert "probability, likelihood, or confidence" in instructions
    assert "two automatic baseline tools" in instructions
