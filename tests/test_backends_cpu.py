"""CPU request/config regressions use only the local fake Ollama HTTP server."""

import json

import pytest

from agent_rf.backends import OllamaBackend
from test_backends import local_chat


CPU_SETTINGS = [({}, False), ({"cpu_only": False}, False), ({"cpu_only": True}, True)]
INVALID_CPU_SETTINGS = [0, 1, "true", "false", None, [], {}]


def _reply(mode):
    action = {"tool": "inspect_pe", "arguments": {"sample_id": "s-cpu"}, "reason": "inspect headers"}
    if mode == "tools":
        message = {"tool_calls": [{"function": {"name": "inspect_pe", "arguments": {
            "sample_id": "s-cpu", "reason": "inspect headers",
        }}}]}
    else:
        message = {"content": json.dumps(action)}
    return json.dumps({"message": message}).encode(), action


@pytest.mark.parametrize("mode", ["tools", "json"])
@pytest.mark.parametrize("cpu_fields,force_cpu", CPU_SETTINGS)
def test_cpu_setting_keeps_fixed_request_bounds_and_existing_action_modes(local_chat, mode, cpu_fields, force_cpu):
    url, replies, requests = local_chat
    reply, expected_action = _reply(mode)
    replies.append(reply)

    action = OllamaBackend(url, "local-cpu-fixture", mode=mode, timeout=2, **cpu_fields).next_action("s-cpu", [])

    expected_options = {"num_predict": 512, "num_ctx": 4096, "temperature": 0}
    if force_cpu:
        expected_options["num_gpu"] = 0
    assert requests[0][1]["options"] == expected_options
    assert action == expected_action
    assert ("tools" in requests[0][1]) == (mode == "tools")
    assert requests[0][1].get("format") == ("json" if mode == "json" else None)


@pytest.mark.parametrize("value", INVALID_CPU_SETTINGS)
def test_backend_rejects_non_boolean_cpu_only(value):
    with pytest.raises(ValueError, match="cpu_only"):
        OllamaBackend("http://127.0.0.1:11434", "local-cpu-fixture", cpu_only=value)


def _analyze_args(tmp_path, config):
    return list(map(str, ["analyze", "--sample", tmp_path / "unopened.exe", "--data-root", tmp_path,
                         "--model", tmp_path / "unopened.joblib", "--output", tmp_path / "reports",
                         "--config", config]))


@pytest.mark.parametrize("cpu_fields,force_cpu", CPU_SETTINGS)
def test_cli_accepts_optional_cpu_only_and_forwards_it_to_real_backend(tmp_path, monkeypatch, local_chat, cpu_fields, force_cpu):
    from agent_rf import cli

    url, replies, requests = local_chat
    replies.append(_reply("tools")[0])
    config = tmp_path / "agent.json"
    config.write_text(json.dumps({"backend": "ollama", "ollama": {
        "url": url, "model": "local-cpu-fixture", **cpu_fields,
    }}), encoding="utf-8")

    def analyze_without_sources(*args, backend, **kwargs):
        assert backend.next_action("s-cpu", [])["tool"] == "inspect_pe"
        return {"status": "completed"}

    monkeypatch.setattr(cli, "analyze_sample", analyze_without_sources)
    assert cli.main(_analyze_args(tmp_path, config)) == 0
    options = requests[0][1]["options"]
    assert options == ({"num_predict": 512, "num_ctx": 4096, "temperature": 0, "num_gpu": 0}
                       if force_cpu else {"num_predict": 512, "num_ctx": 4096, "temperature": 0})


@pytest.mark.parametrize("value", INVALID_CPU_SETTINGS)
def test_cli_rejects_invalid_cpu_only_before_source_analysis(tmp_path, monkeypatch, capsys, value):
    from agent_rf import cli

    config = tmp_path / "agent.json"
    config.write_text(json.dumps({"backend": "ollama", "ollama": {
        "url": "http://127.0.0.1:11434", "model": "local-cpu-fixture", "cpu_only": value,
    }}), encoding="utf-8")

    def forbidden_analysis(*args, **kwargs):
        raise AssertionError("Invalid CPU configuration reached source analysis")

    monkeypatch.setattr(cli, "analyze_sample", forbidden_analysis)
    assert cli.main(_analyze_args(tmp_path, config)) == 1
    assert "cpu_only" in capsys.readouterr().err
    assert not (tmp_path / "reports").exists()
