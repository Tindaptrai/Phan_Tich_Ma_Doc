"""Capture one new Ollama replay from saved baseline JSON; never dispatch actions.

This is diagnostic evidence for a NEW replay. The earlier lost response cannot be
recovered. Raw request and response files stay local; console output is bounded.
"""
import argparse
from contextlib import contextmanager
import hashlib
import importlib
import json
import math
from pathlib import Path
import re
import sys

MAX_REPORT_BYTES = 2 * 1024 * 1024
EXPECTED_MODULE_SHA256 = {
    'tools': '817d2dc28f47b332c76e811f3964df18f739e80f6fca52434564408ebe6724a3',
    'backends': '6dfeef98a92167bc0cd122e1335c0d4901433808f345cb944dea4b67a1a1cf53',
    'agent': 'bbdf2cab367a03e9b7b05b4ec2b2229cfb3831e78e838e24262065c47b8163bc',
}
EXPECTED_SAMPLE_SHA256 = '2b18c3d08b005ea2663934123c303fa043c2961f6d14f7291204f556b1751ef7'
EXPECTED_RF_MODEL_ID = 'rf-import-candidate-33538d8ba82b4f48961d18b6d2f111d2'
EXPECTED_EXTERNAL_TOOLS = ['inspect_packing', 'extract_strings', 'inspect_capabilities']
# Path checks use names only. They never read sample/model files or directories.
GUEST_DATA_ROOT = Path(r'C:\Lab\AgentRF\datasets')
GUEST_MODEL_ROOT = Path(r'C:\Lab\AgentRF\runs\rf-import-candidate-6e179a4e5aa941f9a07ddbc6de523881')
_WINDOWS_PATH = re.compile(r'(?i)(?:[a-z]:[\\/]|\\\\)[^\s\x00-\x1f"<>|]*')


def _preview(value, limit=500):
    text = _WINDOWS_PATH.sub('[REDACTED_WINDOWS_PATH]', str(value))
    return ''.join(char if char.isprintable() else ' ' for char in text)[:limit]


def _exceptions(error):
    chain, seen = [], set()
    while error is not None and id(error) not in seen and len(chain) < 3:
        seen.add(id(error))
        chain.append({'class': type(error).__name__, 'message': _preview(error, 500)})
        error = error.__cause__ if error.__cause__ is not None else error.__context__
    return chain


def _read_report(path):
    with Path(path).open('rb') as stream:
        raw = stream.read(MAX_REPORT_BYTES + 1)
    if len(raw) > MAX_REPORT_BYTES:
        raise ValueError('Saved report exceeds the 2 MiB diagnostic limit')
    report = json.loads(raw)
    if not isinstance(report, dict):
        raise ValueError('Saved report must be an object')
    return report


def _context(report):
    from agent_rf.agent import _model_observation
    sample_id = report.get('sample_id')
    if (not isinstance(sample_id, str) or not 1 <= len(sample_id) <= 120
            or not sample_id.isprintable() or sample_id.strip() != sample_id
            or _WINDOWS_PATH.search(sample_id)):
        raise ValueError('Saved report requires a bounded opaque sample_id')
    observations = report.get('observations')
    if not isinstance(observations, list):
        raise ValueError('Saved report has no observations list')
    selected = []
    for tool in ('inspect_pe', 'predict_rf'):
        entries = [entry for entry in observations if isinstance(entry, dict)
                   and entry.get('source') == 'baseline' and entry.get('tool') == tool
                   and entry.get('status') == 'ok']
        if len(entries) != 1:
            raise ValueError('Saved report requires exactly one successful baseline for ' + tool)
        selected.append(_model_observation(entries[0]))
    inventory = report['tool_availability']['available_external_tools']
    return sample_id, selected, inventory


def _api_summary(raw):
    result = {'success': False}
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeError, RecursionError) as error:
        result['error'] = _exceptions(error)
        return result
    result['success'] = True
    result['root_type'] = type(data).__name__
    if not isinstance(data, dict):
        return result
    message = data.get('message')
    result['message_type'] = type(message).__name__
    if isinstance(message, dict):
        calls = message.get('tool_calls')
        result['tool_calls'] = {'present': 'tool_calls' in message, 'type': type(calls).__name__,
                                'count': len(calls) if isinstance(calls, list) else None, 'first_calls': []}
        if isinstance(calls, list):
            for call in calls[:3]:
                detail = {'type': type(call).__name__}
                function = call.get('function') if isinstance(call, dict) else None
                detail['function_type'] = type(function).__name__
                if isinstance(function, dict):
                    name, arguments = function.get('name'), function.get('arguments')
                    detail['function_name'] = _preview(name, 80)
                    detail['arguments_type'] = type(arguments).__name__
                    if isinstance(arguments, dict):
                        detail['argument_key_types'] = [{
                            'key': _preview(key, 80), 'type': type(value).__name__,
                        } for key, value in list(arguments.items())[:20]]
                        detail['argument_keys_truncated'] = len(arguments) > 20
                        reason = arguments.get('reason')
                        detail['reason'] = {'present': 'reason' in arguments, 'type': type(reason).__name__,
                                            'length': len(reason) if isinstance(reason, str) else None}
                        if isinstance(reason, str):
                            detail['reason']['preview'] = _preview(reason, 240)
                result['tool_calls']['first_calls'].append(detail)
        content = message.get('content')
        result['content'] = {'present': 'content' in message, 'type': type(content).__name__,
                             'length': len(content) if isinstance(content, str) else None}
        if isinstance(content, str):
            result['content']['preview'] = _preview(content, 1500)
    # Never copy thinking or arbitrary top-level/raw response fields.
    for key in ('done', 'done_reason', 'prompt_eval_count', 'eval_count', 'total_duration',
                'load_duration', 'prompt_eval_duration', 'eval_duration'):
        value = data.get(key)
        if key in data and (value is None or type(value) in (bool, int, float, str)):
            result[key] = _preview(value, 160) if isinstance(value, str) else value
    return result


def _action_summary(action):
    if not isinstance(action, dict):
        return {'type': type(action).__name__}
    result = {'tool': _preview(action.get('tool'), 40), 'reason': _preview(action.get('reason'), 240)}
    arguments = action.get('arguments')
    result['arguments_type'] = type(arguments).__name__
    if isinstance(arguments, dict):
        result['argument_key_types'] = [{
            'key': _preview(key, 80), 'type': type(value).__name__,
        } for key, value in list(arguments.items())[:20]]
        # Do not repeat arbitrary returned values or claims into console output.
    return result


def diagnose(report_path: Path, output_dir: Path, backend=None) -> dict:
    """Save one bounded transport capture and return a diagnostic summary.

    Only the saved JSON report is read. A returned action is summarized, never
    dispatched. Output must be a new directory. A backend/parse error is evidence
    and is returned in the summary, rather than rethrown.
    """
    output = Path(output_dir).resolve()
    report_path = Path(report_path).resolve()
    if output == report_path:
        raise ValueError('Output cannot overwrite the saved report')
    output.mkdir(parents=True, exist_ok=False)
    summary = {
        'kind': 'new_replay_not_original_response',
        'meaning': 'One new backend action replay; original lost response is unavailable; no framework completion claim.',
        'request_count': 0, 'backend_next_action_calls': 0, 'tool_invocations': 0,
        'held_out_sources_opened': 0, 'sample_sources_opened': 0, 'rf_artifacts_loaded': 0,
        'response': {'http_status': None, 'content_type': None, 'seen_bytes': 0, 'stored_bytes': 0,
                     'complete': False, 'truncated': False},
        'api_json': {'success': False}, 'exceptions': [],
    }
    raw_capture = bytearray()
    try:
        import agent_rf.backends as backends
        sample_id, observations, inventory = _context(_read_report(report_path))
        if backend is None:
            backend = backends.OllamaBackend('http://127.0.0.1:11434', 'qwen2.5:3b-instruct',
                                            mode='tools', timeout=120, cpu_only=True)
        backend.set_available_tools(inventory)
        original_stream = backends.httpx.stream
        cap = backends.MAX_REPLY_BYTES + 1

        class ResponseProxy:
            def __init__(self, response):
                self.response = response
                summary['response']['http_status'] = response.status_code
                summary['response']['content_type'] = _preview(response.headers.get('content-type', ''), 200)

            def raise_for_status(self):
                return self.response.raise_for_status()

            def iter_raw(self):
                for chunk in self.response.iter_raw():
                    summary['response']['seen_bytes'] += len(chunk)
                    raw_capture.extend(chunk[:max(0, cap - len(raw_capture))])
                    summary['response']['stored_bytes'] = len(raw_capture)
                    summary['response']['truncated'] = summary['response']['seen_bytes'] > backends.MAX_REPLY_BYTES
                    # Yield the exact original chunk: preserve backend deadline/size behavior.
                    yield chunk
                summary['response']['complete'] = True

        @contextmanager
        def capture_stream(*args, **kwargs):
            summary['request_count'] += 1
            if summary['request_count'] != 1:
                raise RuntimeError('Diagnostic permits exactly one HTTP request; no retry')
            with (output / 'request.json').open('x', encoding='utf-8') as stream:
                json.dump(kwargs.get('json'), stream, indent=2, allow_nan=False)
                stream.write('\n')
            with original_stream(*args, **kwargs) as response:
                yield ResponseProxy(response)

        backends.httpx.stream = capture_stream
        try:
            summary['backend_next_action_calls'] += 1
            action = backend.next_action(sample_id, observations)
            summary['parsed_action'] = _action_summary(action)
        finally:
            backends.httpx.stream = original_stream
    except Exception as error:
        summary['exceptions'] = _exceptions(error)
    finally:
        with (output / 'raw_response.bin').open('xb') as stream:
            stream.write(raw_capture)
        summary['api_json'] = _api_summary(raw_capture)
        with (output / 'diagnostic.json').open('x', encoding='utf-8') as stream:
            json.dump(summary, stream, indent=2, allow_nan=False)
            stream.write('\n')
    return summary


def _verify_cli(project, report, output):
    project = project.resolve()
    protected = (project, report.resolve().parent, GUEST_DATA_ROOT.resolve(), GUEST_MODEL_ROOT.resolve())
    if output.exists() or any(output.resolve().is_relative_to(path) for path in protected):
        raise ValueError('Use a fresh output outside project, saved report, samples and model directories')
    sys.path.insert(0, str(project / 'src'))
    for name, expected_hash in EXPECTED_MODULE_SHA256.items():
        expected_path = (project / 'src' / 'agent_rf' / (name + '.py')).resolve()
        module = importlib.import_module('agent_rf.' + name)
        if Path(module.__file__).resolve() != expected_path:
            raise ValueError('Unexpected core module origin: ' + name)
        if hashlib.sha256(expected_path.read_bytes()).hexdigest() != expected_hash:
            raise ValueError('Unexpected core module SHA256: ' + name)
    saved = _read_report(report)
    prediction = saved.get('prediction')
    if (saved.get('sha256') != EXPECTED_SAMPLE_SHA256 or not isinstance(prediction, dict)
            or prediction.get('model_id') != EXPECTED_RF_MODEL_ID
            or prediction.get('binary_prediction') != 1
            or type(prediction.get('rf_score')) not in (int, float)
            or not math.isclose(prediction['rf_score'], 0.9, rel_tol=0, abs_tol=1e-12)
            or saved.get('rf_model_id') != EXPECTED_RF_MODEL_ID
            or saved.get('rf_schema_version') != 'features_v2_import_presence_v1'
            or saved.get('rf_feature_count') != 56
            or saved.get('tool_availability', {}).get('available_external_tools') != EXPECTED_EXTERNAL_TOOLS):
        raise ValueError('Saved report does not match the fixed DEV case/model/prediction/inventory')
    _context(saved)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('project', type=Path)
    parser.add_argument('saved_report', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args(argv)
    _verify_cli(args.project, args.saved_report, args.output)
    summary = diagnose(args.saved_report, args.output)
    print(json.dumps(summary, indent=2, allow_nan=False))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
