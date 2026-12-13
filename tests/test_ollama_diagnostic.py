"""Offline-fixture checks for a single diagnostic Ollama replay."""
import importlib.util
import json
from pathlib import Path

import pytest

from test_backends import local_chat


def load_diagnostic():
    path = Path(__file__).resolve().parents[1] / 'scripts' / 'diagnose_ollama_action.py'
    spec = importlib.util.spec_from_file_location('ollama_diagnostic_under_test', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def saved_report(tmp_path):
    report = {
        'sample_id': 's-opaque-existing',
        'tool_availability': {'available_external_tools': ['inspect_packing', 'extract_strings', 'inspect_capabilities']},
        'observations': [
            {'id': 'o1', 'source': 'baseline', 'tool': 'inspect_pe', 'status': 'ok', 'evidence_ids': ['o1:sections'],
             'result': {'features': {'sections': 3}, 'raw': r'C:\private\sample.exe'}},
            {'id': 'o2', 'source': 'baseline', 'tool': 'predict_rf', 'status': 'ok', 'evidence_ids': ['o2'],
             'result': {'prediction': {'rf_score': 0.9, 'binary_prediction': 1, 'model_path': r'C:\private\model.joblib'}}},
            {'id': 'o3', 'source': 'agent', 'tool': 'extract_strings', 'status': 'ok', 'evidence_ids': ['o3'],
             'result': {'raw': 'secret analyzer output'}},
        ],
    }
    path = tmp_path / 'saved.json'
    path.write_text(json.dumps(report), encoding='utf-8')
    return path


def native_call(reason=True):
    args = {'sample_id': 's-opaque-existing'}
    if reason:
        args['reason'] = 'Review packing signatures'
    return {'function': {'name': 'inspect_packing', 'arguments': args}}


def test_single_call_captures_exact_response_request_and_never_dispatches(local_chat, saved_report, tmp_path):
    from agent_rf.backends import OllamaBackend
    module = load_diagnostic()
    url, replies, requests = local_chat
    raw = json.dumps({'message': {'role': 'assistant', 'content': '', 'tool_calls': [native_call()]},
                      'done': True, 'done_reason': 'stop', 'eval_count': 12}).encode()
    replies.append(raw)
    output = tmp_path / 'diagnostic'
    summary = module.diagnose(saved_report, output, OllamaBackend(url, 'fixture', timeout=2))
    assert summary['kind'] == 'new_replay_not_original_response'
    assert summary['request_count'] == 1 and len(requests) == 1
    assert summary['tool_invocations'] == 0 and summary['held_out_sources_opened'] == 0
    assert summary['parsed_action']['tool'] == 'inspect_packing'
    assert summary['exceptions'] == []
    assert summary['response']['complete'] is True
    assert summary['response']['stored_bytes'] == len(raw)
    assert (output / 'raw_response.bin').read_bytes() == raw
    request = json.loads((output / 'request.json').read_text())
    assert request == requests[0][1]
    context = json.loads(request['messages'][1]['content'])
    assert context['sample_id'] == 's-opaque-existing'
    assert [entry['tool'] for entry in context['observations']] == ['inspect_pe', 'predict_rf']
    assert context['observations'][1]['prediction'] == {'rf_score': 0.9, 'binary_prediction': 1}
    assert 'private' not in json.dumps(request) and 'secret analyzer' not in json.dumps(request)
    assert {tool['function']['name'] for tool in request['tools']} == {'inspect_packing', 'extract_strings', 'inspect_capabilities'}
    assert json.loads((output / 'diagnostic.json').read_text()) == summary


@pytest.mark.parametrize('calls,cause', [([native_call(), native_call()], 'expected one native tool call'),
                                         ([native_call(False)], 'reason')])
def test_invalid_native_shape_preserves_cause_and_raw(local_chat, saved_report, tmp_path, calls, cause):
    from agent_rf.backends import OllamaBackend
    module = load_diagnostic()
    url, replies, requests = local_chat
    raw = json.dumps({'message': {'content': '', 'tool_calls': calls}}).encode()
    replies.append(raw)
    output = tmp_path / 'invalid'
    summary = module.diagnose(saved_report, output, OllamaBackend(url, 'fixture', timeout=2))
    assert len(requests) == summary['request_count'] == 1
    assert summary['exceptions'][0]['class'] == 'BackendError'
    assert cause in summary['exceptions'][1]['message']
    assert summary['api_json']['success'] is True
    assert summary['api_json']['tool_calls']['count'] == len(calls)
    assert (output / 'raw_response.bin').read_bytes() == raw
    assert summary['tool_invocations'] == 0


def test_oversized_reply_keeps_cap_and_original_backend_limit(local_chat, saved_report, tmp_path):
    from agent_rf.backends import MAX_REPLY_BYTES, OllamaBackend
    module = load_diagnostic()
    url, replies, requests = local_chat
    replies.append(b'x' * (MAX_REPLY_BYTES + 1024))
    output = tmp_path / 'oversized'
    summary = module.diagnose(saved_report, output, OllamaBackend(url, 'fixture', timeout=2))
    assert summary['request_count'] == len(requests) == 1
    assert summary['response']['stored_bytes'] == MAX_REPLY_BYTES + 1
    assert summary['response']['seen_bytes'] >= MAX_REPLY_BYTES + 1
    assert summary['response']['truncated'] is True
    assert summary['response']['complete'] is False
    assert len((output / 'raw_response.bin').read_bytes()) == MAX_REPLY_BYTES + 1
    assert 'size limit' in summary['exceptions'][0]['message']


def test_transport_restored_and_console_summary_redacts_paths(local_chat, saved_report, tmp_path):
    import agent_rf.backends as backends
    module = load_diagnostic()
    url, replies, requests = local_chat
    original = backends.httpx.stream
    content = r'C:\private\sample.exe ' + 'z' * 2000
    raw = json.dumps({'message': {'content': content, 'thinking': 'DO NOT EXPOSE ME'}, 'done': True}).encode()
    replies.append(raw)
    summary = module.diagnose(saved_report, tmp_path / 'error', backends.OllamaBackend(url, 'fixture', timeout=2))
    assert backends.httpx.stream is original
    assert summary['request_count'] == len(requests) == 1
    assert summary['exceptions'][0]['class'] == 'BackendError'
    assert len(summary['api_json']['content']['preview']) <= 1500
    console_json = json.dumps(summary)
    assert 'private' not in console_json and 'DO NOT EXPOSE ME' not in console_json
    assert '[REDACTED_WINDOWS_PATH]' in console_json
