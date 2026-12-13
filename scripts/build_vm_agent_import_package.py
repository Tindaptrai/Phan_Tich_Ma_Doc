"""Build a guest-only candidate consumer update and two-DEV scripted smoke kit."""

import hashlib
import json
import zipfile
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
OUTPUT = REPO.parent / "outputs"
PACKAGE = "AgentRF_agent_import_20261122.zip"
MODULES = ("import_candidate.py", "tools.py", "agent.py")
OLD_HASHES = {
    "import_candidate.py": None,
    "tools.py": "726932c63a1cb7b15b4084e0c7d2155b50c8a5e9d798b12466c6e2786f7a0f37",
    "agent.py": "010fba5d82de752b06e74efd6652ca57f6a6ad6094ee0b582e55b017e319c753",
}
MODEL = r"C:\Lab\AgentRF\runs\rf-import-candidate-6e179a4e5aa941f9a07ddbc6de523881\rf_import_candidate.joblib"
MODEL_SHA256 = "e99b58b5ef1dd765417927191d26ddf84884cd1387f4be1d75914cf4d47e1756"
METADATA_SHA256 = "f8821204e9f97060dd96c24df8de437d33d4d146847583887ee23459cea4dee6"


UPDATE_SCRIPT = r'''& {
    $ErrorActionPreference = 'Stop'
    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $Project = 'C:\Lab\AgentRF\agent_rf'
    $Runs = 'C:\Lab\AgentRF\runs'
    $Python = Join-Path $Project '.venv\Scripts\python.exe'
    $Payload = Join-Path $PSScriptRoot 'payload'
    $Model = '__MODEL__'
    Set-Location -LiteralPath $Project
    $Code = @'
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True
if len(sys.argv) != 7:
    raise ValueError('Expected project, runs, payload, model, model SHA and metadata SHA')
project, runs, payload, model = (Path(value).resolve(strict=True) for value in sys.argv[1:5])
model_hash, metadata_hash = sys.argv[5:7]
expected = __NEW_HASHES_REPR__
old_hashes = __OLD_HASHES_REPR__
order = ('import_candidate.py', 'tools.py', 'agent.py')
module_root = project / 'src' / 'agent_rf'
if module_root.resolve(strict=True) != module_root or not module_root.is_relative_to(project):
    raise ValueError('Refusing a redirected module directory')

def digest(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1048576), b''):
            value.update(block)
    return value.hexdigest()

def original_at(path):
    if path.is_symlink() or path.resolve() != path or path.parent.resolve(strict=True) != module_root:
        raise ValueError('Refusing a redirected module path: ' + str(path))
    if not path.exists():
        return None
    if not path.is_file():
        raise ValueError('Expected a regular module file: ' + str(path))
    return path.read_bytes()

originals, candidates = {}, {}
for name in order:
    target, candidate = module_root / name, payload / name
    if candidate.resolve(strict=True) != candidate or not candidate.is_file():
        raise ValueError('Refusing a redirected/missing payload: ' + name)
    raw = candidate.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected[name]:
        raise ValueError('Payload checksum differs: ' + name)
    compile(raw, str(target), 'exec')
    candidates[name] = raw
    original = original_at(target)
    actual = hashlib.sha256(original).hexdigest() if original is not None else None
    if actual not in {old_hashes[name], expected[name]} or (original is None and old_hashes[name] is not None):
        raise ValueError('Unrecognized local edit or missing original; preserved: ' + name)
    spec = importlib.util.find_spec('agent_rf.' + name[:-3])
    if spec is not None and Path(spec.origin).resolve(strict=True) != target:
        raise ValueError('The selected venv imports another project: ' + name)
    if original is not None and spec is None:
        raise ValueError('The selected venv cannot find this editable module: ' + name)
    originals[name] = original

# Both trusted artifact hashes are checked before the first joblib load.
if digest(model) != model_hash or digest(model.with_suffix('.json')) != metadata_hash:
    raise ValueError('Candidate artifact/metadata checksum differs; no modules changed')
candidate_spec = importlib.util.spec_from_file_location('agent_rf._update_candidate', payload / 'import_candidate.py')
candidate_module = importlib.util.module_from_spec(candidate_spec)
sys.modules[candidate_spec.name] = candidate_module
exec(compile(candidates['import_candidate.py'], str(payload / 'import_candidate.py'), 'exec'), candidate_module.__dict__)
bundle = candidate_module.load_import_candidate(model)
metadata = bundle['metadata']
if metadata.get('schema_version') != 'features_v2_import_presence_v1' or metadata.get('status') != 'candidate_not_frozen':
    raise ValueError('Expected a separate, unfrozen import candidate')

changes = [name for name in order if originals[name] != candidates[name]]
backup = None
record = {'status': 'already_current', 'project': str(project), 'module_order': list(order),
          'before_sha256': {name: hashlib.sha256(raw).hexdigest() if raw is not None else None
                            for name, raw in originals.items()},
          'after_sha256': expected, 'model_sha256': model_hash, 'metadata_sha256': metadata_hash,
          'model_id': metadata['model_id'], 'updated_at_utc': datetime.now(timezone.utc).isoformat()}

def replace_bytes(target, raw, before):
    temporary = target.with_name('.agent-import-' + uuid.uuid4().hex + '.tmp')
    try:
        with temporary.open('xb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        if original_at(target) != before:
            raise ValueError('Module changed during preparation: ' + target.name)
        os.replace(temporary, target)
    finally:
        if temporary.exists():
            temporary.unlink()

fresh_code = r"""
import hashlib, importlib, json, sys
from pathlib import Path
root = Path(sys.argv[1]).resolve(strict=True) / 'src' / 'agent_rf'
expected = json.loads(sys.argv[2])
for name in ('import_candidate.py', 'tools.py', 'agent.py'):
    module = importlib.import_module('agent_rf.' + name[:-3])
    path = Path(module.__file__).resolve(strict=True)
    if path != root / name or hashlib.sha256(path.read_bytes()).hexdigest() != expected[name]:
        raise ValueError('Fresh import origin/checksum differs: ' + name)
"""
attempted = []
if changes:
    backup = runs / ('agent-import-update-' + uuid.uuid4().hex)
    backup.mkdir(exist_ok=False)
    for name in order:
        if originals[name] is not None:
            with (backup / (name + '.before')).open('xb') as stream:
                stream.write(originals[name])
                stream.flush()
                os.fsync(stream.fileno())
    record['status'] = 'prepared'
    log = backup / 'update.json'
    with log.open('x', encoding='utf-8') as stream:
        json.dump(record, stream, indent=2)
    try:
        for name in changes:
            attempted.append(name)
            replace_bytes(module_root / name, candidates[name], originals[name])
            if digest(module_root / name) != expected[name]:
                raise ValueError('Installed module checksum differs: ' + name)
        subprocess.run([sys.executable, '-B', '-c', fresh_code, str(project), json.dumps(expected)],
                       stdin=subprocess.DEVNULL, stderr=sys.stdout, shell=False, check=True, timeout=30)
        record['status'] = 'applied'
    except BaseException:
        rollback = {}
        for name in reversed(attempted):
            target = module_root / name
            try:
                current = original_at(target)
                if current == originals[name]:
                    rollback[name] = 'unchanged'
                elif current != candidates[name]:
                    rollback[name] = 'refused_changed_local_file'
                elif originals[name] is None:
                    target.unlink()
                    rollback[name] = 'removed_new_module'
                else:
                    replace_bytes(target, originals[name], current)
                    rollback[name] = 'restored'
            except Exception as error:
                rollback[name] = 'failed_' + type(error).__name__
        record['status'] = 'failed_rolled_back' if all(value in ('unchanged', 'removed_new_module', 'restored')
                                                      for value in rollback.values()) else 'failed_manual_recovery'
        record['rollback'] = rollback
        log.write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8')
        raise
    log.write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8')
else:
    subprocess.run([sys.executable, '-B', '-c', fresh_code, str(project), json.dumps(expected)],
                   stdin=subprocess.DEVNULL, stderr=sys.stdout, shell=False, check=True, timeout=30)
print(json.dumps({'module_update': record['status'], 'backup': str(backup) if backup else None,
                  'module_hashes': expected, 'model_id': metadata['model_id'], 'candidate_preflight': 'passed',
                  'fresh_imports': 'passed'}, indent=2))
'@
    $Code | & $Python -u - $Project $Runs $Payload $Model '__MODEL_HASH__' '__METADATA_HASH__'
    if ($LASTEXITCODE -ne 0) { throw 'Agent import update failed. Inspect the error and backup above.' }
}
'''


SMOKE_SCRIPT = r'''& {
    $ErrorActionPreference = 'Stop'
    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $Project = 'C:\Lab\AgentRF\agent_rf'
    $Python = Join-Path $Project '.venv\Scripts\python.exe'
    $Dataset = 'C:\Lab\AgentRF\datasets\reviewed-2618e2f8fee342dcb2a8d4f6b34b5ec4\dataset'
    $Split = Join-Path $Dataset 'e2_split.csv'
    $Model = '__MODEL__'
    $Output = Join-Path 'C:\Lab\AgentRF\runs' ('agent-import-dev-smoke-' + [guid]::NewGuid().ToString('N'))
    $Cases = '[{"sample_id":"s-2b18c3d08b005ea2663934123c303fa043c2961f6d14f7291204f556b1751ef7","sha256":"2b18c3d08b005ea2663934123c303fa043c2961f6d14f7291204f556b1751ef7"},{"sample_id":"s-b63e053ca2a1800517a3e08076660c61a40f4e80c77147f152e4b24392e820d3","sha256":"b63e053ca2a1800517a3e08076660c61a40f4e80c77147f152e4b24392e820d3"}]'
    $CasesBase64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($Cases))
    Set-Location -LiteralPath $Project
    $Code = @'
import base64
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
if len(sys.argv) != 9:
    raise ValueError('Expected project, dataset, split, model, two artifact hashes, new output and base64 cases JSON')
project, root, split, model = (Path(value).resolve(strict=True) for value in sys.argv[1:5])
model_hash, metadata_hash = sys.argv[5:7]
output = Path(sys.argv[7]).resolve()
cases = json.loads(base64.b64decode(sys.argv[8], validate=True))
if not isinstance(cases, list) or len(cases) != 2 or len({row['sample_id'] for row in cases}) != 2:
    raise ValueError('Expected exactly two distinct fixed DEV cases')
expected_modules = __NEW_HASHES_REPR__
for name, expected in expected_modules.items():
    spec = importlib.util.find_spec('agent_rf.' + name[:-3])
    path = project / 'src' / 'agent_rf' / name
    if spec is None or Path(spec.origin).resolve(strict=True) != path or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError('Installed module origin/checksum differs: ' + name)

def digest(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1048576), b''):
            value.update(block)
    return value.hexdigest()

def check_model():
    if digest(model) != model_hash or digest(model.with_suffix('.json')) != metadata_hash:
        raise ValueError('Candidate artifact/metadata checksum differs')

check_model()  # Must precede every initial joblib load.
from agent_rf.agent import analyze_sample
from agent_rf.backends import FixtureBackend
from agent_rf.dataset import load_manifest
from agent_rf.features import MAX_FILE_BYTES, extract_features
from agent_rf.import_candidate import load_import_candidate, predict_import_candidate
from agent_rf.tools import resolve_sample

bundle = load_import_candidate(model)
metadata = bundle['metadata']
if metadata['schema_version'] != 'features_v2_import_presence_v1' or metadata['status'] != 'candidate_not_frozen':
    raise ValueError('Expected the separate, unfrozen import candidate')
rows = {row['sample_id']: row for row in load_manifest(split)}
split_hash = digest(split)

def check_sample(path, expected):
    with path.open('rb') as stream:
        raw = stream.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES or hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError('Fixed DEV source changed or exceeds the PE size limit')

prepared = []
for case in cases:
    row = rows.get(case['sample_id'])
    if (row is None or row['split_role'] != 'dev' or row['label_status'] != 'approved'
            or row['label'] not in ('0', '1') or row['sha256'] != case['sha256']):
        raise ValueError('Fixed case is not the expected approved DEV ID/SHA')
    sample = resolve_sample(Path(row['relative_path']), root)
    check_sample(sample, case['sha256'])
    prepared.append((case, sample))
if output.exists():
    raise FileExistsError('Use a fresh smoke output: ' + str(output))
if any(output.is_relative_to(parent) for parent in (project, root, model.parent)):
    raise ValueError('Smoke output must be outside the project, samples and model run')
output.mkdir(parents=True, exist_ok=False)
results = []
for number, (case, sample) in enumerate(prepared, 1):
    check_model()
    check_sample(sample, case['sha256'])
    measured = extract_features(sample, expected_sha256=case['sha256'])
    if measured['status'] != 'ok':
        raise ValueError('Fixed DEV PE measurement failed')
    direct = predict_import_candidate(bundle, sample, measured)
    destination = output / ('case-' + str(number))
    report = analyze_sample(sample, root, model, destination, backend=FixtureBackend(),
                            max_steps=6, tool_config={}, domain=metadata['domain'])
    check_sample(sample, case['sha256'])
    check_model()
    if (report['sha256'] != case['sha256'] or report['backend'] != 'fixture_backend'
            or report['status'] != 'completed' or report['prediction'] != direct
            or report['rf_model_id'] != metadata['model_id']
            or report['rf_schema_version'] != metadata['schema_version']
            or report['rf_feature_count'] != len(metadata['feature_names'])
            or any(entry['tool'] not in ('inspect_pe', 'predict_rf') for entry in report['observations'])):
        raise ValueError('Agent candidate wiring/score/report check failed')
    if json.loads((destination / 'report.json').read_text(encoding='utf-8')) != report:
        raise ValueError('Saved report differs from returned report')
    results.append({'registered_sample_id': case['sample_id'], 'sha256': case['sha256'],
                    'report_directory': str(destination), 'workflow_status': report['status'],
                    'backend': report['backend'], 'model_id': direct['model_id'],
                    'rf_schema_version': direct['schema_version'], 'feature_count': direct['feature_count'],
                    'import_feature_count': direct['import_feature_count'],
                    'model_status': direct['status'], 'rf_score': direct['rf_score'],
                    'binary_prediction': direct['binary_prediction'], 'sample_hash_verified_before_after': True,
                    'report_hashes': {name: digest(destination / name)
                                      for name in ('report.json', 'report.md', 'agent_trace.jsonl')}})
if digest(split) != split_hash:
    raise ValueError('Split metadata changed during smoke')
summary = {'output': str(output), 'status': 'dev_in_sample_functional_smoke', 'backend': 'fixture_backend',
           'model_id': metadata['model_id'], 'candidate_status': metadata['status'],
           'model_sha256': model_hash, 'metadata_sha256': metadata_hash,
           'rf_schema_version': metadata['schema_version'], 'feature_count': len(metadata['feature_names']),
           'cases': results, 'held_out_sources_opened': 0,
           'limitations': ['Two preselected DEV training cases; functional wiring only, no accuracy estimate.',
                           'FixtureBackend is deterministic scripted orchestration, not live ReAct or Ollama.',
                           'No native analyzers, model fitting, API calls, source execution, freeze or test evaluation.',
                           'Candidate is not frozen; baseline/model files preserved and all 95 holdout sources remain unopened.']}
with (output / 'smoke_summary.json').open('x', encoding='utf-8') as stream:
    json.dump(summary, stream, indent=2)
print(json.dumps(summary, indent=2))
'@
    $Code | & $Python -u - $Project $Dataset $Split $Model '__MODEL_HASH__' '__METADATA_HASH__' $Output $CasesBase64
    if ($LASTEXITCODE -ne 0) { throw 'Two-DEV Agent smoke failed. Inspect the error above.' }
    Write-Host "`nAGENT IMPORT DEV SMOKE READY: $Output"
}
'''


NOTES = '''AGENT RF IMPORT CONSUMER - 22/11/2026

1. CAP_NHAT_AGENT_RF_IMPORT.ps1 checks all old/new module hashes and payloads,
   compiles them, verifies the known candidate joblib + JSON hashes before loading,
   and preflights the candidate consumer. Unknown local edits are preserved.
   Originals are backed up in a new runs/agent-import-update-<guid> directory.
   Atomic replacements run import_candidate.py -> tools.py -> agent.py; a failed
   update/fresh import restores only files still owned by this update.
2. KIEM_TRA_AGENT_RF_IMPORT.ps1 runs only two fixed approved DEV sources with
   FixtureBackend, the existing unfrozen candidate, pre/post source hashes and
   fresh JSON/Markdown/trace reports. No native analyzers or LLM are called.

This is dev_in_sample_functional_smoke. Scripted FixtureBackend is not live ReAct;
the candidate was trained on these DEV cases. Scores are not new CV, calibrated
confidence, held-out accuracy, or an outside-lab guarantee. No 95 test sources are
opened. Baseline/model files are preserved. No installation, network or VM safety
settings are changed. Live Ollama and independent evaluation remain separate.

Copy AgentRF_agent_import_20261122.zip to C:\\Lab\\AgentRF in the VM. Use the
separately delivered CHAY_AGENT_RF_IMPORT.txt. It verifies the ZIP before
extraction and every packaged payload/script before the first script runs.
'''


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def build():
    package = OUTPUT / PACKAGE
    if package.exists():
        raise FileExistsError(f"Preserve any published kit: {package}")
    payloads = {name: (REPO / "src" / "agent_rf" / name).read_bytes() for name in MODULES}
    module_hashes = {name: sha(raw) for name, raw in payloads.items()}

    def render(template):
        return (template.replace("__NEW_HASHES_REPR__", repr(module_hashes))
                .replace("__OLD_HASHES_REPR__", repr(OLD_HASHES)).replace("__MODEL__", MODEL)
                .replace("__MODEL_HASH__", MODEL_SHA256).replace("__METADATA_HASH__", METADATA_SHA256))

    scripts = ("CAP_NHAT_AGENT_RF_IMPORT.ps1", "KIEM_TRA_AGENT_RF_IMPORT.ps1")
    files = {scripts[0]: render(UPDATE_SCRIPT).encode("utf-8-sig"),
             scripts[1]: render(SMOKE_SCRIPT).encode("utf-8-sig"), "DOC_TRUOC.txt": NOTES.encode("utf-8")}
    files.update({"payload/" + name: raw for name, raw in payloads.items()})
    checksums = {name: sha(raw) for name, raw in files.items()}
    files["SHA256SUMS.txt"] = ("\n".join(f"{digest}  {name}" for name, digest in checksums.items()) + "\n").encode("ascii")
    OUTPUT.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(package, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, raw in files.items():
            info = zipfile.ZipInfo(name, date_time=(2026, 11, 22, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, raw)
    package_hash = sha(package.read_bytes())
    rows = ",\n".join(f"        @('{name}', '{digest}')" for name, digest in checksums.items())
    script_rows = ", ".join("'" + name + "'" for name in scripts)
    launcher = r'''& {
    $ErrorActionPreference = 'Stop'
    Import-Module Microsoft.PowerShell.Utility -Scope Local
    $Python = 'C:\Lab\AgentRF\agent_rf\.venv\Scripts\python.exe'
    $Archive = 'C:\Lab\AgentRF\__PACKAGE__'
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $Archive).Hash.ToLowerInvariant() -ne '__PACKAGE_HASH__') { throw 'ZIP checksum differs. Copy the original kit again.' }
    $Stage = Join-Path 'C:\Lab\AgentRF' ('agent-import-kit-' + [guid]::NewGuid().ToString('N'))
    & $Python -c "import pathlib,sys,zipfile; p=pathlib.Path(sys.argv[2]); p.mkdir(exist_ok=False); z=zipfile.ZipFile(sys.argv[1]); assert z.testzip() is None; z.extractall(p)" $Archive $Stage
    if ($LASTEXITCODE -ne 0) { throw 'ZIP extraction failed.' }
    $Files = @(
__FILE_ROWS__
    )
    foreach ($Item in $Files) {
        $File = Join-Path $Stage $Item[0]
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $File).Hash.ToLowerInvariant() -ne $Item[1]) { throw ('File checksum differs: ' + $Item[0]) }
    }
    $Shell = if ([Environment]::Is64BitProcess) {
        Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    } else {
        Join-Path $env:WINDIR 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    }
    foreach ($Name in @(__SCRIPT_ROWS__)) {
        Write-Host ('RUNNING: ' + $Name)
        & $Shell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Stage $Name)
        if ($LASTEXITCODE -ne 0) { throw ('Stopped at: ' + $Name) }
    }
}
'''.replace("__PACKAGE__", PACKAGE).replace("__PACKAGE_HASH__", package_hash).replace("__FILE_ROWS__", rows).replace("__SCRIPT_ROWS__", script_rows)
    command = OUTPUT / "CHAY_AGENT_RF_IMPORT.txt"
    command.write_text(launcher, encoding="utf-8-sig")
    (OUTPUT / PACKAGE.replace(".zip", "_SHA256.txt")).write_text(f"{package_hash}  {PACKAGE}\n", encoding="ascii")
    result = {"package": str(package), "bytes": package.stat().st_size, "sha256": package_hash,
              "launcher": str(command), "file_hashes": checksums, "module_hashes": module_hashes,
              "old_module_hashes": OLD_HASHES}
    print(json.dumps(result, indent=2))
    return result


if __name__ == "__main__":
    build()
