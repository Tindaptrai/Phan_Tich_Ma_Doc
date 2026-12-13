import json

import pytest

from helpers import make_pe


class ScriptedBackend:
    name = "test_backend"
    model = None

    def __init__(self, *actions):
        self.actions = iter(actions)

    def next_action(self, sample_id, observations):
        tool, arguments = next(self.actions)
        return {"tool": tool, "arguments": {"sample_id": sample_id, **arguments}, "reason": "test scenario"}


def analyze(tmp_path, backend, *, raw=None, max_steps=4, tool_config=None):
    from agent_rf.agent import analyze_sample

    sample = tmp_path / "bienthe_g2_would_disclose_ground_truth.exe"
    sample.write_bytes(make_pe() if raw is None else raw)
    output = tmp_path / "reports"
    report = analyze_sample(
        sample, tmp_path, tmp_path / "missing.joblib", output,
        backend=backend, max_steps=max_steps, tool_config=tool_config,
    )
    assert json.loads((output / "report.json").read_text(encoding="utf-8")) == report
    assert (output / "report.md").is_file()
    assert (output / "agent_trace.jsonl").is_file()
    return report


@pytest.mark.parametrize("tool,arguments", [
    ("shell", {"command": "whoami"}),
    ("inspect_pe", {"path": "C:/outside.exe"}),
    ("extract_strings", {"sample_id": "unknown"}),
    ("inspect_capabilities", {"command": "whoami"}),
])
def test_dispatcher_rejects_unknown_tools_or_arguments(tmp_path, tool, arguments):
    report = analyze(tmp_path, ScriptedBackend((tool, arguments)))
    assert report["status"] == "needs_review"
    assert report["errors"][-1]["status"] == "invalid_action"
    assert not any(
        entry["tool"] == tool and entry["status"] == "ok" and entry["source"] == "agent"
        for entry in report["observations"]
    )


def test_missing_model_is_explicit_and_never_fabricates_prediction(tmp_path):
    report = analyze(tmp_path, ScriptedBackend(("finish", {"claims": []})))
    assert report["status"] == "needs_review"
    assert report["prediction"] is None
    assert any(entry["status"] == "missing_model" for entry in report["observations"])


@pytest.mark.parametrize("raw", [b"\x80", b"not a model"])
def test_corrupt_model_still_produces_review_report(tmp_path, raw):
    (tmp_path / "missing.joblib").write_bytes(raw)
    report = analyze(tmp_path, ScriptedBackend(("finish", {"claims": []})))
    assert report["status"] == "needs_review"
    assert report["prediction"] is None
    assert any(entry["status"] == "model_error" for entry in report["observations"])


@pytest.mark.parametrize("prefix_length", [3, 4, 7])
def test_truncated_joblib_still_produces_review_report(tmp_path, prefix_length):
    from io import BytesIO

    import joblib

    serialized = BytesIO()
    joblib.dump({"payload": "a locally generated artifact"}, serialized)
    (tmp_path / "missing.joblib").write_bytes(serialized.getvalue()[:prefix_length])
    report = analyze(tmp_path, ScriptedBackend(("finish", {"claims": []})))
    assert report["status"] == "needs_review"
    assert report["prediction"] is None
    assert any(entry["status"] == "model_error" for entry in report["observations"])


def test_unsupported_input_cannot_support_a_finish_claim(tmp_path):
    report = analyze(tmp_path, ScriptedBackend(("finish", {"claims": [{
        "text": "A parsed PE", "evidence_ids": ["o1:so_import"],
    }]})), raw=b"this is not a PE")
    assert report["prediction"] is None
    assert report["claims"] == []
    assert report["observations"][0]["status"] == "unsupported"
    assert report["errors"][-1]["status"] == "invalid_evidence"


@pytest.mark.parametrize("reference", ["unknown", "o3", "o2", "o1:absent_feature"])
def test_finish_rejects_unknown_and_failed_observations(tmp_path, reference):
    report = analyze(tmp_path, ScriptedBackend(
        ("test_yara", {}),
        ("finish", {"claims": [{"text": "No suspicious data", "evidence_ids": [reference]}]}),
    ))
    assert report["claims"] == []
    assert report["errors"][-1]["status"] == "invalid_evidence"
    assert next(entry for entry in report["observations"] if entry["id"] == "o3")["status"] == "missing_tool"


def test_finish_accepts_successful_feature_evidence(tmp_path):
    claim = {"text": "One imported DLL", "evidence_ids": ["o1:so_dll"]}
    report = analyze(tmp_path, ScriptedBackend(("finish", {"claims": [claim]})))
    assert report["claims"] == [claim]
    assert report["evidence"]["o1:so_dll"]["value"] == 1


def test_repeated_tool_cannot_run_past_limit(tmp_path):
    report = analyze(tmp_path, ScriptedBackend(("inspect_pe", {}), ("inspect_pe", {})))
    assert report["errors"][-1]["status"] == "repeated_tool"
    assert [item["tool"] for item in report["observations"] if item["source"] == "agent"] == ["inspect_pe"]


def test_model_cannot_exceed_action_budget(tmp_path):
    report = analyze(tmp_path, ScriptedBackend(("inspect_pe", {}), ("test_yara", {})), max_steps=1)
    assert report["errors"][-1]["status"] == "budget_exhausted"
    assert len([item for item in report["observations"] if item["source"] == "agent"]) == 1


def test_backend_only_receives_filtered_observations(tmp_path):
    class Backend(ScriptedBackend):
        def next_action(self, sample_id, observations):
            model_context = json.dumps([sample_id, observations])
            for secret in ("bienthe_g2", str(tmp_path), "fixture.dll", "CreateFileW"):
                assert secret not in model_context
            assert "so_import" in model_context
            return super().next_action(sample_id, observations)

    analyze(tmp_path, Backend(("finish", {"claims": []})))


def test_external_capture_has_output_and_runtime_bounds():
    import sys

    from agent_rf.tools import run_static_process

    result = run_static_process([sys.executable, "-c", "print('z' * 100000)"], timeout=5, max_bytes=32)
    assert result["status"] == "output_limit"
    assert len(result["output"].encode("utf-8")) <= 32
    result = run_static_process([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.2, max_bytes=32)
    assert result["status"] == "tool_timeout"


@pytest.mark.parametrize("destination", ["report.json", "report.md", "agent_trace.jsonl"])
def test_occupied_report_target_is_rejected_before_analysis(tmp_path, destination):
    output = tmp_path / "reports"
    output.mkdir()
    target = output / destination
    target.write_text("existing report or model sidecar", encoding="utf-8")
    with pytest.raises(FileExistsError, match=destination):
        analyze(tmp_path, ScriptedBackend())
    assert target.read_text(encoding="utf-8") == "existing report or model sidecar"
    assert list(output.iterdir()) == [target]


def test_dangling_report_symlink_is_rejected(tmp_path):
    output = tmp_path / "reports"
    output.mkdir()
    outside = tmp_path / "missing.json"
    target = output / "report.json"
    try:
        target.symlink_to(outside)
    except OSError:
        pytest.skip("This test requires permission to create a symlink")
    with pytest.raises(FileExistsError, match="report.json"):
        analyze(tmp_path, ScriptedBackend())
    assert target.is_symlink()
    assert not outside.exists()


@pytest.mark.parametrize("tool,raw,summary", [
    ("inspect_packing", json.dumps({"detects": [{
        "filetype": "PE32", "parentfilepart": "Header",
        "values": [{"type": "Packer", "name": "UPX", "version": "4.24",
                    "info": "NRV,brute", "string": "Packer: UPX(4.24)[NRV,brute]"}],
    }]}), {"packer_hits": 1, "protector_hits": 0}),
    ("inspect_packing", json.dumps({"detects": [{
        "filetype": "PE32", "parentfilepart": "Header",
        "values": [{"type": "Compiler", "name": "MinGW", "version": "", "info": "",
                    "string": "Compiler: MinGW"}],
    }]}), {"packer_hits": 0, "protector_hits": 0}),
    ("inspect_packing", '{"detects":[]}', {"packer_hits": 0, "protector_hits": 0}),
    ("inspect_packing", '{"detects":[{"values":[],"path":"bienthe_g2.exe"}]}', None),
    ("test_yara", "3\r\n", {"matched_rules": 3}),
    ("test_yara", "0\n", {"matched_rules": 0}),
    ("test_yara", "warning in bienthe_g2.exe\n0\n", None),
    ("test_yara", "", None),
])
def test_external_tool_findings_reach_agent_without_raw_text(tmp_path, monkeypatch, tool, raw, summary):
    import sys

    from agent_rf import tools

    rules = tmp_path / "static.yar"
    rules.touch()
    config = {"diec": sys.executable, "yara": sys.executable, "yara_rules": str(rules)}
    reference = "o3:packing" if tool == "inspect_packing" else "o3:yara_matches"
    expected_status = "ok" if summary is not None else "tool_parse_error"

    def fake_process(argv, *, timeout, max_bytes):
        assert argv[1] == ("-j" if tool == "inspect_packing" else "--count")
        return {"status": "ok", "exit_code": 0, "output": raw}

    monkeypatch.setattr(tools, "run_static_process", fake_process)

    class InspectBackend(ScriptedBackend):
        def next_action(self, sample_id, observations):
            if len(observations) == 3:
                latest = observations[-1]
                shared = json.dumps(latest)
                for secret in ("bienthe_g2", str(tmp_path), "UPX", "MinGW", "NRV,brute"):
                    assert secret not in shared
                assert latest["status"] == expected_status
                assert latest.get("summary") == summary
                assert (reference in latest["evidence_ids"]) == (summary is not None)
            return super().next_action(sample_id, observations)

    report = analyze(tmp_path, InspectBackend(
        (tool, {}), ("finish", {"claims": [{"text": "Tool result", "evidence_ids": [reference]}]}),
    ), tool_config=config)
    assert report["observations"][-1]["result"]["output"] == raw
    if summary is None:
        assert report["errors"][-1]["status"] == "invalid_evidence"
        assert report["claims"] == []
    else:
        assert report["evidence"][reference]["summary"] == summary
        assert report["claims"][0]["evidence_ids"] == [reference]
