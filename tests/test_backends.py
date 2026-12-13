import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

import pytest


@pytest.fixture
def local_chat():
    replies, requests = [], []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            requests.append((self.path, json.loads(body)))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(replies.pop(0))

        def log_message(self, *_):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", replies, requests
        finally:
            server.shutdown()
            thread.join()


def test_native_ollama_tool_call_over_local_http(local_chat):
    from agent_rf.backends import OllamaBackend

    url, replies, requests = local_chat
    replies.append(json.dumps({"message": {"tool_calls": [{"function": {
        "name": "inspect_pe", "arguments": {"sample_id": "s-demo", "reason": "inspect headers"},
    }}]}}).encode())
    action = OllamaBackend(url, "local-test", timeout=2).next_action("s-demo", [])
    assert action == {"tool": "inspect_pe", "arguments": {"sample_id": "s-demo"}, "reason": "inspect headers"}
    assert requests[0][0] == "/api/chat"
    assert requests[0][1]["model"] == "local-test"
    assert requests[0][1]["stream"] is False
    assert "inspect_pe" in {tool["function"]["name"] for tool in requests[0][1]["tools"]}


def test_ollama_json_action_fallback(local_chat):
    from agent_rf.backends import OllamaBackend

    url, replies, requests = local_chat
    action = {"tool": "finish", "arguments": {"sample_id": "s-demo", "claims": []}, "reason": "review"}
    replies.append(json.dumps({"message": {"content": json.dumps(action)}}).encode())
    answer = OllamaBackend(url, "local-test", mode="json", timeout=2).next_action("s-demo", [])
    assert answer == action
    assert requests[0][1]["format"] == "json"
    assert "tools" not in requests[0][1]


@pytest.mark.parametrize("payload", [b"bad json", b'{"message":{"content":"unfinished"}}', b'{"message":[]}', b"[]" ])
def test_ollama_rejects_bad_http_json(local_chat, payload):
    from agent_rf.backends import BackendError, OllamaBackend

    url, replies, _ = local_chat
    replies.append(payload)
    with pytest.raises(BackendError):
        OllamaBackend(url, "local-test", timeout=2).next_action("s-demo", [])
