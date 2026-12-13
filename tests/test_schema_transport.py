"""Opt-in structured output uses fake local HTTP and synthetic controller inputs."""

import json
from copy import deepcopy
from types import SimpleNamespace

import pytest

from agent_rf.backends import BackendError, OllamaBackend, _CLAIMS_SCHEMA
from test_backends import local_chat
from test_live_review_policy import analysis_case


SAMPLE = "s-opaque-schema-fixture"
INVENTORY = ["inspect_packing", "extract_strings", "inspect_capabilities"]
BASELINE = [
    {"tool": "inspect_pe", "source": "baseline", "status": "ok", "evidence_ids": ["o1:so_section"]},
    {"tool": "predict_rf", "source": "baseline", "status": "ok", "evidence_ids": ["o2"]},
]
ATTEMPT = {"tool": "inspect_packing", "source": "agent", "status": "tool_error", "evidence_ids": ["o3"]}


def _wire(**changes):
    return {"tool": "inspect_packing", "sample_id": SAMPLE,
            "reason": "Review the configured analyzer.", "claims": [], **changes}


def _backend(local_chat, **kwargs):
    backend = OllamaBackend(local_chat[0], "qwen2.5:3b", mode="schema", timeout=2, **kwargs)
    backend.set_available_tools(INVENTORY)
    return backend


def _enqueue(local_chat, wire):
    local_chat[1].append(json.dumps({"message": {"content": json.dumps(wire)}}).encode())


def test_schema_first_review_request_locks_flat_wire_and_configured_inventory(local_chat):
    backend = _backend(local_chat, cpu_only=True)
    _enqueue(local_chat, _wire())

    action = backend.next_action(SAMPLE, BASELINE)

    assert action == {"tool": "inspect_packing", "arguments": {"sample_id": SAMPLE},
                      "reason": "Review the configured analyzer."}
    path, payload = local_chat[2][0]
    assert path == "/api/chat"
    assert payload["model"] == "qwen2.5:3b"
    assert payload["stream"] is False
    assert payload["options"] == {"num_predict": 512, "num_ctx": 4096, "temperature": 0, "num_gpu": 0}
    assert "tools" not in payload
    schema = payload["format"]
    assert schema["type"] == "object"
    assert schema["additionalProperties"] is False
    assert set(schema["required"]) == set(schema["properties"]) == {"tool", "sample_id", "reason", "claims"}
    assert schema["properties"]["tool"] == {"type": "string", "enum": INVENTORY}
    assert schema["properties"]["sample_id"] == {"type": "string", "enum": [SAMPLE]}
    assert schema["properties"]["reason"] == {"type": "string", "minLength": 1, "maxLength": 240}
    claims = schema["properties"]["claims"]
    assert claims["maxItems"] == 0
    assert claims["items"]["properties"]["evidence_ids"]["items"] == {
        "type": "string", "enum": ["o1:so_section", "o2"],
    }
    context = json.loads(payload["messages"][1]["content"])
    assert context["response_schema"] == schema
    assert context["available_tools"] == INVENTORY
    assert context["sample_id"] == SAMPLE
    assert context["valid_evidence_ids"] == ["o1:so_section", "o2"]
    instructions = payload["messages"][0]["content"]
    assert "flat" in instructions and "claims" in instructions
    assert "native tool calls" in instructions
    assert "not independently verified" in instructions


def test_finish_schema_uses_successful_ids_and_is_fresh_for_each_request(local_chat):
    original = deepcopy(_CLAIMS_SCHEMA)
    backend = _backend(local_chat)
    _enqueue(local_chat, _wire(tool="finish"))
    backend.next_action(SAMPLE, [ATTEMPT])
    first = local_chat[2][-1][1]["format"]
    assert first["properties"]["tool"]["enum"] == ["extract_strings", "inspect_capabilities", "finish"]
    assert first["properties"]["claims"]["maxItems"] == 0
    assert "enum" not in first["properties"]["claims"]["items"]["properties"]["evidence_ids"]["items"]
    first["properties"]["claims"]["items"]["properties"]["text"]["maxLength"] = 1

    observations = BASELINE + [ATTEMPT, {
        "tool": "extract_strings", "source": "baseline", "status": "ok",
        "evidence_ids": ["o4", "o4", "", None, 3, "x" * 121, " spaced ", "line\nbreak"],
    }]
    _enqueue(local_chat, _wire(tool="finish", sample_id="s-second"))
    backend.next_action("s-second", observations)
    second = local_chat[2][-1][1]["format"]
    claims = second["properties"]["claims"]
    assert claims["maxItems"] == 6
    assert claims["items"]["properties"]["text"]["maxLength"] == 320
    assert claims["items"]["properties"]["evidence_ids"]["items"] == {
        "type": "string", "enum": ["o1:so_section", "o2", "o4"],
    }
    assert second["properties"]["sample_id"]["enum"] == ["s-second"]
    assert _CLAIMS_SCHEMA == original


def test_finish_claim_values_are_preserved_for_controller_citation_validation(local_chat):
    claim = {"text": "A model interpretation.", "evidence_ids": ["unregistered-id"]}
    _enqueue(local_chat, _wire(tool="finish", claims=[claim]))

    action = _backend(local_chat).next_action(SAMPLE, BASELINE + [ATTEMPT])

    assert action == {"tool": "finish", "arguments": {"sample_id": SAMPLE, "claims": [claim]},
                      "reason": "Review the configured analyzer."}


@pytest.mark.parametrize("wire", [
    _wire(sample_id="s-wrong"), _wire(tool="test_yara"), _wire(tool="finish"),
    _wire(tool=[]), _wire(extra=True), {"tool": "inspect_packing", "sample_id": SAMPLE, "reason": "review"},
    {"tool": "inspect_packing", "arguments": {"sample_id": SAMPLE}, "reason": "review"},
    _wire(claims=[{"text": "Never discard this.", "evidence_ids": ["o2"]}]),
    _wire(claims={}), _wire(claims=None), _wire(reason=" "), _wire(reason="x" * 241),
    [], "text", None,
])
def test_schema_rejects_invalid_wire_without_retry_or_fallback(local_chat, wire):
    _enqueue(local_chat, wire)
    with pytest.raises(BackendError, match="one valid JSON action"):
        _backend(local_chat).next_action(SAMPLE, BASELINE)
    assert len(local_chat[2]) == 1


@pytest.mark.parametrize("claims", [
    {}, None, [None], [{"text": "claim"}], [{"text": "claim", "evidence_ids": ["o2"], "extra": 1}],
    [{"text": 3, "evidence_ids": ["o2"]}], [{"text": "x" * 321, "evidence_ids": ["o2"]}],
    [{"text": "claim", "evidence_ids": "o2"}], [{"text": "claim", "evidence_ids": []}],
    [{"text": "claim", "evidence_ids": ["o2"] * 7}], [{"text": "claim", "evidence_ids": [3]}],
    [{"text": "claim", "evidence_ids": ["x" * 121]}],
    [{"text": "claim", "evidence_ids": ["o2"]}] * 7,
])
def test_schema_rejects_unbounded_or_malformed_finish_claims(local_chat, claims):
    _enqueue(local_chat, _wire(tool="finish", claims=claims))
    with pytest.raises(BackendError, match="one valid JSON action"):
        _backend(local_chat).next_action(SAMPLE, BASELINE + [ATTEMPT])
    assert len(local_chat[2]) == 1


@pytest.mark.parametrize("message", [
    {"role": "assistant", "content": ""},
    {"content": json.dumps(_wire()), "tool_calls": []},
    {"content": "", "tool_calls": [{"function": {
        "name": "inspect_packing", "arguments": {"sample_id": SAMPLE, "reason": "review"},
    }}]},
])
def test_schema_does_not_accept_empty_content_or_native_calls(local_chat, message):
    local_chat[1].append(json.dumps({"message": message, "done": True,
                                      "done_reason": "stop", "eval_count": 92}).encode())
    with pytest.raises(BackendError, match="one valid JSON action"):
        _backend(local_chat).next_action(SAMPLE, BASELINE)
    assert len(local_chat[2]) == 1


def test_schema_keeps_reply_byte_bound(local_chat):
    local_chat[1].append(b" " * 32_769)
    with pytest.raises(BackendError, match="size limit"):
        _backend(local_chat).next_action(SAMPLE, BASELINE)
    assert len(local_chat[2]) == 1


def test_schema_cpu_default_does_not_force_gpu_options(local_chat):
    _enqueue(local_chat, _wire())
    _backend(local_chat).next_action(SAMPLE, BASELINE)
    assert local_chat[2][0][1]["options"] == {"num_predict": 512, "num_ctx": 4096, "temperature": 0}


def test_schema_bad_citation_reaches_existing_controller_rejection_audit(
    local_chat, analysis_case, monkeypatch,
):
    from agent_rf import agent

    monkeypatch.setattr(agent, "uuid4", lambda: SimpleNamespace(hex="opaque-schema-fixture"))
    claim = {"text": "An unsupported interpretation.", "evidence_ids": ["unknown-reference"]}
    _enqueue(local_chat, _wire())
    _enqueue(local_chat, _wire(tool="finish", claims=[claim]))

    report, trace, _ = analysis_case[0](_backend(local_chat))

    assert report["status"] == "needs_review"
    assert report["claims"] == []
    assert report["errors"][-1]["status"] == "invalid_evidence"
    assert report["rejected_claims"][0]["claims"][0]["text"] == claim["text"]
    assert report["rejected_claims"][0]["claims"][0]["evidence_ids"] == claim["evidence_ids"]
    assert any(entry["event"] == "rejected_finish" for entry in trace)
    assert len(local_chat[2]) == 2


def test_cli_accepts_schema_with_existing_config_fields_without_opening_sources(tmp_path, monkeypatch, local_chat):
    from agent_rf import cli

    config = tmp_path / "schema.json"
    config.write_text(json.dumps({"backend": "ollama", "max_steps": 6, "ollama": {
        "url": local_chat[0], "model": "qwen2.5:3b", "mode": "schema", "cpu_only": True,
        "timeout_seconds": 2,
    }}), encoding="utf-8")
    _enqueue(local_chat, _wire())

    def analyze_without_sources(*args, backend, max_steps, **kwargs):
        assert max_steps == 6
        backend.set_available_tools(INVENTORY)
        assert backend.next_action(SAMPLE, BASELINE)["tool"] == "inspect_packing"
        return {"status": "completed"}

    monkeypatch.setattr(cli, "analyze_sample", analyze_without_sources)
    args = ["analyze", "--sample", tmp_path / "unopened.exe", "--data-root", tmp_path,
            "--model", tmp_path / "unopened.joblib", "--output", tmp_path / "reports", "--config", config]
    assert cli.main(list(map(str, args))) == 0
    assert isinstance(local_chat[2][0][1]["format"], dict)
    assert local_chat[2][0][1]["options"]["num_gpu"] == 0
    assert not (tmp_path / "reports").exists()
