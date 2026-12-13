"""Build opt-in schema action transport with per-step response capture."""

import importlib.util
import json
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('review_builder', REPO / 'scripts/build_vm_live_review_package.py')
review = importlib.util.module_from_spec(spec)
spec.loader.exec_module(review)
review.PACKAGE = 'AgentRF_schema_transport_update.zip'
review.LAUNCHER = 'CHAY_AGENT_SCHEMA_CPU.txt'
review.STAGES = ('01_CAP_NHAT_SCHEMA_TRANSPORT.ps1', '02_CHAY_AGENT_SCHEMA_DEV.ps1')
review.OLD = {
    'tools.py': '817d2dc28f47b332c76e811f3964df18f739e80f6fca52434564408ebe6724a3',
    'backends.py': '6dfeef98a92167bc0cd122e1335c0d4901433808f345cb944dea4b67a1a1cf53',
    'agent.py': 'bbdf2cab367a03e9b7b05b4ec2b2229cfb3831e78e838e24262065c47b8163bc',
}
review.RUN_PREFIX = 'agent-schema-dev-'
review.SUMMARY_STATUS = 'dev_in_sample_schema_live_run'
review.SUCCESS_LINE = 'LIVE SCHEMA AGENT DEV RUN RECORDED'
review.FRESH_EXTRA = '''
instance.set_available_tools(['inspect_packing'])
schema_instance = OllamaBackend('http://127.0.0.1:11434', 'qwen2.5:3b-instruct', mode='schema', cpu_only=True)
if schema_instance.mode != 'schema': raise ValueError('Schema transport contract missing')
'''
review.EXTRA_FILES = {
    'config/agent.ollama.schema.cpu.example.json': REPO / 'config/agent.ollama.schema.cpu.example.json',
    'helpers/capture_ollama_transport.py': REPO / 'scripts/capture_ollama_transport.py',
    'helpers/diagnose_ollama_action.py': REPO / 'scripts/diagnose_ollama_action.py',
}


def transform_runner(runner):
    runner = runner.replace("(Join-Path $CpuKit 'config\\agent.ollama.cpu.example.json')", "(Join-Path $PSScriptRoot 'config\\agent.ollama.schema.cpu.example.json')")
    runner = runner.replace("'mode':'tools'", "'mode':'schema'")
    old = """report = analyze_sample(sample, root, model, output / 'agent', backend=backend, max_steps=6,
                        tool_config=config.get('tools'), domain=metadata['domain'])"""
    new = """helpers = config_path.parent.parent / 'helpers'
def helper_namespace(name):
    namespace = {'__name__':'guest_capture_helper'}
    path = helpers / name
    exec(compile(path.read_bytes(), str(path), 'exec'), namespace)
    return namespace
capture = helper_namespace('capture_ollama_transport.py')['capture_http']
summarize = helper_namespace('diagnose_ollama_action.py')['_api_summary']
with capture(output / 'http', max_requests=6, summarize=summarize) as http_records:
    report = analyze_sample(sample, root, model, output / 'agent', backend=backend, max_steps=6,
                            tool_config=config.get('tools'), domain=metadata['domain'])"""
    if runner.count(old) != 1:
        raise ValueError('Agent runner call boundary changed')
    runner = runner.replace(old, new)
    runner = runner.replace("'errors':report['errors'],", "'errors':report['errors'], 'ollama_mode':settings['mode'], 'http_responses':http_records,")
    return runner


review.RUNNER_TRANSFORM = transform_runner


def build(output_dir):
    return review.build(output_dir)


if __name__ == '__main__':
    print(json.dumps(build(REPO.parent / 'outputs'), indent=2))
