"""HTTP capture fixtures never call models, tools, or sample parsers."""

from contextlib import contextmanager
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from agent_rf import backends
from test_backends import local_chat


def _capture():
    path = Path(__file__).parents[1] / "scripts/capture_ollama_transport.py"
    assert path.is_file(), "Transport capture helper is not implemented"
    namespace = {"__name__": "capture_helpers"}  # Exactly the guest's file-free exec namespace.
    exec(compile(path.read_bytes(), str(path), "exec"), namespace)
    assert "__file__" not in namespace
    return SimpleNamespace(**namespace)


def _reply():
    return json.dumps({"message": {"content": json.dumps({
        "tool": "inspect_pe", "arguments": {"sample_id": "s-capture"}, "reason": "inspect headers",
    })}}).encode()


def test_two_requests_capture_original_payloads_responses_and_restore(tmp_path, local_chat):
    module = _capture()
    url, replies, requests = local_chat
    replies.extend([_reply(), _reply()])
    original = backends.httpx.stream
    with module.capture_http(tmp_path / "capture", summarize=lambda raw: {"bytes": len(raw)}) as records:
        backend = backends.OllamaBackend(url, "fake", mode="json", timeout=2)
        assert backend.next_action("s-capture", [])["tool"] == "inspect_pe"
        assert backend.next_action("s-capture", [])["tool"] == "inspect_pe"
    assert backends.httpx.stream is original
    assert len(records) == len(requests) == 2
    for index, record in enumerate(records, 1):
        directory = tmp_path / "capture" / f"{index:02}"
        assert json.loads((directory / "request.json").read_text()) == requests[index - 1][1]
        assert (directory / "raw_response.bin").read_bytes() == _reply()
        assert record["http_status"] == 200
        assert record["seen_bytes"] == record["stored_bytes"] == len(_reply())
        assert record["complete"] is True and record["truncated"] is False
        assert record["api_summary"] == {"bytes": len(_reply())}
        assert json.loads((directory / "summary.json").read_text()) == record


def test_empty_content_parser_error_is_captured_propagated_and_stream_restored(tmp_path, local_chat):
    module = _capture()
    url, replies, _ = local_chat
    raw = b'{"message":{"content":""}}'
    replies.append(raw)
    original = backends.httpx.stream
    with pytest.raises(backends.BackendError, match="valid JSON action"):
        with module.capture_http(tmp_path / "capture", summarize=lambda data: {"content_length": len(json.loads(data)["message"]["content"])}) as records:
            backends.OllamaBackend(url, "fake", mode="json", timeout=2).next_action("s-capture", [])
    assert backends.httpx.stream is original
    assert (tmp_path / "capture/01/raw_response.bin").read_bytes() == raw
    assert records[0]["api_summary"] == {"content_length": 0}
    assert records[0]["complete"] is True
    assert records[0]["error"]["type"] == "BackendError"
    assert len(records[0]["error"]["message"]) <= 500
    assert json.loads((tmp_path / "capture/01/summary.json").read_text()) == records[0]


def test_oversized_response_keeps_original_backend_limit_and_bounded_capture(tmp_path, local_chat):
    module = _capture()
    url, replies, _ = local_chat
    replies.append(b"z" * (backends.MAX_REPLY_BYTES + 5000))
    original = backends.httpx.stream
    with pytest.raises(backends.BackendError, match="size limit"):
        with module.capture_http(tmp_path / "capture") as records:
            backends.OllamaBackend(url, "fake", timeout=2).next_action("s-capture", [])
    assert backends.httpx.stream is original
    retained = (tmp_path / "capture/01/raw_response.bin").read_bytes()
    assert retained == b"z" * (backends.MAX_REPLY_BYTES + 1)
    assert records[0]["stored_bytes"] == backends.MAX_REPLY_BYTES + 1
    assert records[0]["seen_bytes"] > backends.MAX_REPLY_BYTES
    assert records[0]["truncated"] is True
    assert records[0]["error"]["type"] == "BackendError"


def test_existing_directory_is_preserved_before_patching_or_http(tmp_path):
    module = _capture()
    directory = tmp_path / "capture"
    directory.mkdir()
    marker = directory / "existing.txt"
    marker.write_text("preserve")
    original = backends.httpx.stream
    with pytest.raises(FileExistsError):
        with module.capture_http(directory):
            raise AssertionError("Existing capture directory was accepted")
    assert backends.httpx.stream is original
    assert marker.read_text() == "preserve"


def test_summary_failure_does_not_mask_original_stream_exception(tmp_path, monkeypatch):
    module = _capture()
    original_error = OSError("original fake transport failure")

    @contextmanager
    def fail_stream(*args, **kwargs):
        raise original_error
        yield

    def fail_summary(raw):
        raise ValueError("summary failed")

    monkeypatch.setattr(backends.httpx, "stream", fail_stream)
    with pytest.raises(OSError) as caught:
        with module.capture_http(tmp_path / "capture", summarize=fail_summary) as records:
            with backends.httpx.stream("POST", "http://fake", json={}):
                pass
    assert caught.value is original_error
    assert backends.httpx.stream is fail_stream
    assert records[0]["error"]["type"] == "OSError"
    assert records[0]["summarize_error"]["type"] == "ValueError"


def test_yielded_chunks_keep_identity_and_request_cap_prevents_extra_http(tmp_path, monkeypatch):
    module = _capture()
    first, second = bytes([65, 66]), bytes([67, 68])
    calls = []

    @contextmanager
    def stream(*args, **kwargs):
        calls.append(True)
        yield SimpleNamespace(status_code=200, headers={"content-type": "application/json"},
                              iter_raw=lambda: iter([first, second]))

    monkeypatch.setattr(backends.httpx, "stream", stream)
    with module.capture_http(tmp_path / "capture", max_requests=1) as records:
        with backends.httpx.stream("POST", "http://fake", json={}) as response:
            chunks = list(response.iter_raw())
        assert chunks[0] is first and chunks[1] is second
        with pytest.raises(RuntimeError, match="request limit"):
            with backends.httpx.stream("POST", "http://fake", json={}):
                pass
    assert len(calls) == 1
    assert records[0]["content_type"] == "application/json"
    assert (tmp_path / "capture/01/raw_response.bin").read_bytes() == b"ABCD"


@pytest.mark.parametrize("limit", [0, 7, True, "6"])
def test_invalid_request_cap_is_rejected(tmp_path, limit):
    with pytest.raises(ValueError, match="max_requests"):
        with _capture().capture_http(tmp_path / "capture", max_requests=limit):
            pass
