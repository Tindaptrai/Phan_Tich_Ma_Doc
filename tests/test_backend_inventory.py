"""Backend inventory and citation prompts use only a fake local HTTP server."""

import json
from copy import deepcopy

import pytest

from agent_rf.backends import OllamaBackend, _CLAIMS_SCHEMA
from test_backends import local_chat


def _observation(tool, *, status="ok", refs=(), source="baseline"):
    return {"id": "fixture", "tool": tool, "status": status, "source": source,
            "evidence_ids": list(refs)}


BASELINE = [_observation("inspect_pe", refs=["o1:so_section"]),
            _observation("predict_rf", refs=["o2"])]


def _request(local_chat, backend, observations):
    _, replies, requests = local_chat
    replies.append(json.dumps({"message": {"content": json.dumps({
        "tool": "finish", "arguments": {"sample_id": "s-inventory", "claims": []},
        "reason": "Finish the fake request.",
    })}}).encode())
    backend.next_action("s-inventory", observations)
    return requests[-1][1]


def _offered(payload):
    if "tools" in payload:
        return {entry["function"]["name"] for entry in payload["tools"]}
    return set(payload["messages"][0]["content"].split("Available tools: ", 1)[1].split(".", 1)[0].split(", "))


@pytest.mark.parametrize("inventory", [None, "test_yara", ("test_yara",), {},
                                        ["finish"], ["inspect_pe"], ["bogus"],
                                        [1], ["test_yara", "test_yara"]])
def test_inventory_rejects_unknown_duplicate_and_non_list_inputs(inventory):
    backend = OllamaBackend("http://127.0.0.1:11434", "fake-http-only")
    with pytest.raises(ValueError, match="available.*tools"):
        backend.set_available_tools(inventory)


@pytest.mark.parametrize("mode", ["tools", "json"])
def test_inventory_is_copied_and_only_configured_tools_are_offered(local_chat, mode):
    backend = OllamaBackend(local_chat[0], "fake-http-only", mode=mode, timeout=2)
    inventory = ["inspect_capabilities", "inspect_packing"]
    backend.set_available_tools(inventory)
    inventory[:] = ["test_yara"]

    payload = _request(local_chat, backend, BASELINE)

    assert _offered(payload) == {"inspect_packing", "inspect_capabilities"}
    context = json.loads(payload["messages"][1]["content"])
    assert context["available_tools"] == ["inspect_packing", "inspect_capabilities"]
    assert context["valid_evidence_ids"] == ["o1:so_section", "o2"]
    assert "yara" not in json.dumps(context["available_tools"])


@pytest.mark.parametrize("mode", ["tools", "json"])
def test_inventory_filter_retains_attempt_and_finish_policy(local_chat, mode):
    backend = OllamaBackend(local_chat[0], "fake-http-only", mode=mode, timeout=2)
    backend.set_available_tools(["inspect_packing", "test_yara"])
    observations = BASELINE + [_observation("test_yara", status="tool_error", source="agent")]

    payload = _request(local_chat, backend, observations)

    assert _offered(payload) == {"inspect_packing", "finish"}
    assert json.loads(payload["messages"][1]["content"])["available_tools"] == ["inspect_packing", "finish"]


@pytest.mark.parametrize("mode", ["tools", "json"])
def test_unset_inventory_preserves_standalone_legacy_choices(local_chat, mode):
    backend = OllamaBackend(local_chat[0], "fake-http-only", mode=mode, timeout=2)
    payload = _request(local_chat, backend, [])
    assert _offered(payload) == {"inspect_pe", "predict_rf", "inspect_packing", "extract_strings",
                                 "inspect_capabilities", "test_yara", "finish"}


@pytest.mark.parametrize("mode", ["tools", "json"])
def test_empty_inventory_removes_external_choices_only(local_chat, mode):
    backend = OllamaBackend(local_chat[0], "fake-http-only", mode=mode, timeout=2)
    backend.set_available_tools([])
    payload = _request(local_chat, backend, [])
    assert _offered(payload) == {"inspect_pe", "predict_rf", "finish"}


def _claims_schema(payload):
    return next(entry["function"]["parameters"]["properties"]["claims"]
                for entry in payload["tools"] if entry["function"]["name"] == "finish")


@pytest.mark.parametrize("mode", ["tools", "json"])
def test_only_successful_valid_citations_reach_finish_guidance(local_chat, mode):
    backend = OllamaBackend(local_chat[0], "fake-http-only", mode=mode, timeout=2)
    observations = BASELINE + [
        _observation("test_yara", status="tool_error", refs=["o3:yara_matches"], source="agent"),
        _observation("extract_strings", refs=["o4", "o4", "", None, 3, "x" * 121], source="agent"),
    ]

    payload = _request(local_chat, backend, observations)

    context = json.loads(payload["messages"][1]["content"])
    assert context["valid_evidence_ids"] == ["o1:so_section", "o2", "o4"]
    if mode == "tools":
        schema = _claims_schema(payload)
        assert schema["items"]["properties"]["evidence_ids"]["items"] == {
            "type": "string", "enum": ["o1:so_section", "o2", "o4"],
        }
        assert schema["maxItems"] == 6


def test_empty_successful_citations_require_empty_claims_without_mutating_shared_schema(local_chat):
    original = deepcopy(_CLAIMS_SCHEMA)
    backend = OllamaBackend(local_chat[0], "fake-http-only", timeout=2)
    failed = [_observation("test_yara", status="missing_tool", refs=["o3:yara_matches"], source="agent")]

    first = _claims_schema(_request(local_chat, backend, failed))
    assert first["maxItems"] == 0
    assert "enum" not in first["items"]["properties"]["evidence_ids"]["items"]

    second = _claims_schema(_request(local_chat, backend, BASELINE + failed))
    assert second["maxItems"] == 6
    assert second["items"]["properties"]["evidence_ids"]["items"]["enum"] == ["o1:so_section", "o2"]
    assert _CLAIMS_SCHEMA == original
