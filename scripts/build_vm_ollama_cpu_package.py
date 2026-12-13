"""Build, but never execute, a pinned portable CPU Ollama kit for the FLARE VM.

API: build(runtime_root, models_root, output_dir).  The caller supplies already
verified vendor files; this builder performs no downloads or native execution.
The three guest stages have separate, extractable ``$Code = @'`` Python blocks.
"""

import argparse
import hashlib
import json
import re
import shutil
import stat
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory


REPO = Path(__file__).resolve().parents[1]
PACKAGE = "AgentRF_Ollama_CPU_Qwen25_3B_offline.zip"
LAUNCHER = "CHAY_OLLAMA_CPU_OFFLINE.txt"
VERSION = "0.40.17"
MODEL_NAME = "qwen2.5:3b-instruct"
MANIFEST_SHA256 = "357c53fb659c5076de1d65ccb0b397446227b71a42be9d1603d46168015c9e4b"
UPSTREAM_SHA256 = "3dd80f6e3a9699f2eadf4ac418f00529cee594df9557541806eda1f1f3f5588a"
UPSTREAM_URL = "https://github.com/ollama/ollama/releases/download/v0.40.17/ollama-windows-amd64.zip"
MODULES = ("backends.py", "cli.py")
OLD_HASHES = {
    "backends.py": "1eb2e9693ff4b2851382850f4b6be4134e370f6fff2736a2917f8b38644ebc7b",
    "cli.py": "f89cc6b2cc74ee1a993e6c6909ddd484eeadf88c66b9db5014105b0a1d9363a9",
}
MODEL = r"C:\Lab\AgentRF\runs\rf-import-candidate-6e179a4e5aa941f9a07ddbc6de523881\rf_import_candidate.joblib"
MODEL_SHA256 = "e99b58b5ef1dd765417927191d26ddf84884cd1387f4be1d75914cf4d47e1756"
METADATA_SHA256 = "f8821204e9f97060dd96c24df8de437d33d4d146847583887ee23459cea4dee6"
DATA_ROOT = r"C:\Lab\AgentRF\datasets\reviewed-2618e2f8fee342dcb2a8d4f6b34b5ec4\dataset"
SPLIT_FINGERPRINT = "9aa8fc83c55e1ecf0e901675fb18401a535b2c41280c56d54b0998ceca0ea347"
CASE_SHA256 = "2b18c3d08b005ea2663934123c303fa043c2961f6d14f7291204f556b1751ef7"
SCRIPTS = ("01_CAP_NHAT_CPU_BACKEND.ps1", "02_KHOI_DONG_OLLAMA_CPU.ps1", "03_CHAY_AGENT_CPU_DEV.ps1")


def digest(path):
    value = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _name(value):
    path = PurePosixPath(value)
    _require(value and not path.is_absolute() and ".." not in path.parts
             and "\\" not in value and ":" not in value and str(path) == value,
             "Unsafe package member: " + value)
    _require(all(part and not part.endswith((".", " ")) for part in path.parts), "Unsafe package member")
    return value


def _file(path):
    path = Path(path)
    for ancestor in (*reversed(path.parents), path):
        info = ancestor.lstat()
        _require(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400,
                 "Refusing redirected vendor input: " + str(ancestor))
    _require(path.is_file(), "Expected a regular file: " + str(path))
    return path


COMMON = r'''function Assert-KitFiles([string] $ExpectedManifestHash) {
    if ($ExpectedManifestHash -notmatch '^[0-9a-f]{64}$') { throw 'Missing trusted manifest hash.' }
    $ManifestPath = Join-Path $PSScriptRoot 'FILE_MANIFEST.json'
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $ManifestPath).Hash.ToLowerInvariant() -ne $ExpectedManifestHash) { throw 'Kit manifest checksum differs.' }
    $Manifest = Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($Item in $Manifest.files) {
        if ($Item.path -match '(^|/)\.\.(/|$)|[:\\]' -or $Item.path.StartsWith('/')) { throw 'Unsafe kit path.' }
        $Target = Join-Path $PSScriptRoot $Item.path
        $Info = Get-Item -LiteralPath $Target -Force
        if ($Info.PSIsContainer -or ($Info.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $Info.Length -ne $Item.size) { throw ('Kit file size/type differs: ' + $Item.path) }
        if ($Info.Length -ge 67108864) { Write-Host ('Verifying large kit file: ' + $Item.path) }
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $Target).Hash.ToLowerInvariant() -ne $Item.sha256) { throw ('Kit file checksum differs: ' + $Item.path) }
    }
    return $Manifest
}

function Get-OwnedServer([object] $Record) {
    if ($null -eq $Record -or [int]$Record.pid -le 0) { throw 'Missing owned server record.' }
    $Current = Get-Process -Id ([int]$Record.pid) -ErrorAction Stop
    if ($Current.Path -ne [string]$Record.executable -or $Current.StartTime.ToUniversalTime().Ticks -ne [long]$Record.start_time_ticks) { throw 'Server PID/path/start time no longer belongs to this run.' }
    return $Current
}

function Stop-OwnedServer([object] $Record) {
    try {
        $Current = Get-OwnedServer $Record
        Stop-Process -Id $Current.Id -Force -ErrorAction Stop
        $Current.WaitForExit(5000) | Out-Null
    } catch {
        Write-Warning ('Only the recorded owned process can be stopped; inspect logs/PID: ' + $_.Exception.Message)
    }
}

function Assert-OwnedListener([object] $Record) {
    $null = Get-OwnedServer $Record
    $Listeners = @(Get-NetTCPConnection -LocalPort 11434 -State Listen -ErrorAction SilentlyContinue)
    if ($Listeners.Count -ne 1 -or $Listeners[0].LocalAddress -ne '127.0.0.1' -or $Listeners[0].OwningProcess -ne [int]$Record.pid) { throw 'The loopback listener is not owned by this newly started server.' }
}
'''


UPDATE = r'''param([Parameter(Mandatory)][string] $ManifestHash)
& {
    $ErrorActionPreference = 'Stop'
    Import-Module Microsoft.PowerShell.Utility -Scope Local
    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    . (Join-Path $PSScriptRoot 'KIT_COMMON.ps1')
    $Manifest = Assert-KitFiles $ManifestHash
    $Project = 'C:\Lab\AgentRF\agent_rf'
    $Python = Join-Path $Project '.venv\Scripts\python.exe'
    Set-Location -LiteralPath $Project
    $Code = @'
import hashlib, importlib.util, json, os, subprocess, sys, uuid
from datetime import datetime, timezone
from pathlib import Path
sys.dont_write_bytecode = True
project, runs, payload = (Path(value).resolve(strict=True) for value in sys.argv[1:4])
expected, old = __NEW_HASHES__, __OLD_HASHES__
root = project / 'src' / 'agent_rf'
if root.resolve(strict=True) != root:
    raise ValueError('Refusing a redirected source directory')
def raw_at(path):
    if path.is_symlink() or path.resolve(strict=True) != path or not path.is_file():
        raise ValueError('Refusing a redirected/missing module: ' + str(path))
    return path.read_bytes()
originals, candidates = {}, {}
for name in ('backends.py', 'cli.py'):
    candidate = raw_at(payload / name)
    if hashlib.sha256(candidate).hexdigest() != expected[name]:
        raise ValueError('Payload hash differs: ' + name)
    compile(candidate, str(root / name), 'exec')
    before = raw_at(root / name)
    if hashlib.sha256(before).hexdigest() not in {old[name], expected[name]}:
        raise ValueError('Unrecognized local edits preserved: ' + name)
    spec = importlib.util.find_spec('agent_rf.' + name[:-3])
    if spec is None or Path(spec.origin).resolve(strict=True) != root / name:
        raise ValueError('The selected venv imports another project')
    originals[name], candidates[name] = before, candidate
changes = [name for name in candidates if originals[name] != candidates[name]]
backup = runs / ('ollama-cpu-backend-update-' + uuid.uuid4().hex)
backup.mkdir(exist_ok=False)
record = {'status': 'prepared', 'backup': str(backup), 'before_sha256': {name: hashlib.sha256(raw).hexdigest() for name, raw in originals.items()},
          'after_sha256': expected, 'updated_at_utc': datetime.now(timezone.utc).isoformat()}
for name, raw in originals.items():
    with (backup / (name + '.before')).open('xb') as stream:
        stream.write(raw)
def replace(path, raw, before):
    temporary = path.with_name('.ollama-cpu-' + uuid.uuid4().hex + '.tmp')
    try:
        with temporary.open('xb') as stream:
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        if raw_at(path) != before:
            raise ValueError('Module changed during update')
        os.replace(temporary, path)
    finally:
        if temporary.exists(): temporary.unlink()
fresh = r"""
import hashlib, importlib, inspect, json, sys
from pathlib import Path
root, expected = Path(sys.argv[1]) / 'src' / 'agent_rf', json.loads(sys.argv[2])
for name in ('backends.py', 'cli.py'):
    module = importlib.import_module('agent_rf.' + name[:-3])
    path = Path(module.__file__).resolve(strict=True)
    if path != root / name or hashlib.sha256(path.read_bytes()).hexdigest() != expected[name]:
        raise ValueError('Fresh import origin/hash differs')
from agent_rf.backends import OllamaBackend
instance = OllamaBackend('http://127.0.0.1:11434', 'qwen2.5:3b-instruct', cpu_only=True)
if instance.cpu_only is not True: raise ValueError('CPU backend contract differs')
"""
attempted = []
try:
    for name in changes:
        attempted.append(name)
        replace(root / name, candidates[name], originals[name])
    subprocess.run([sys.executable, '-B', '-c', fresh, str(project), json.dumps(expected)],
                   check=True, timeout=30, stdin=subprocess.DEVNULL, stderr=sys.stdout, shell=False)
    record['status'] = 'applied' if changes else 'already_current'
except BaseException:
    record['status'] = 'failed_rolled_back'
    for name in reversed(attempted):
        if raw_at(root / name) == candidates[name]:
            replace(root / name, originals[name], candidates[name])
        else:
            record['status'] = 'failed_external_changes_preserved'
    raise
finally:
    (backup / 'update.json').write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8')
print(json.dumps(record, indent=2))
'@
    $Code | & $Python -B -u - $Project 'C:\Lab\AgentRF\runs' (Join-Path $PSScriptRoot 'payload')
    if ($LASTEXITCODE -ne 0) { throw 'CPU backend update failed; inspect the preserved backup/log.' }
}
'''


SERVER = r'''param([Parameter(Mandatory)][string] $ManifestHash)
& {
    $ErrorActionPreference = 'Stop'
    Import-Module Microsoft.PowerShell.Utility -Scope Local
    . (Join-Path $PSScriptRoot 'KIT_COMMON.ps1')
    $Manifest = Assert-KitFiles $ManifestHash
    if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit guest PowerShell.' }
    if (@([Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() | Where-Object Port -eq 11434).Count -ne 0) { throw 'Port 11434 is occupied. Refusing an unknown server.' }
    $Pointer = Join-Path $PSScriptRoot 'server_session.json'
    if (Test-Path -LiteralPath $Pointer) { throw 'This kit already has a server session. Preserve it and inspect its PID/logs.' }
    $Executable = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot 'runtime\ollama.exe')).Path
    $Models = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot 'models')).Path
    $Run = Join-Path 'C:\Lab\AgentRF\runs' ('ollama-cpu-server-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $Run | Out-Null
    $Stdout = Join-Path $Run 'stdout.log'
    $Stderr = Join-Path $Run 'stderr.log'
    $Values = @{
        OLLAMA_HOST='127.0.0.1:11434'; OLLAMA_MODELS=$Models; OLLAMA_NO_CLOUD='1';
        OLLAMA_NUM_PARALLEL='1'; OLLAMA_MAX_LOADED_MODELS='1'; OLLAMA_CONTEXT_LENGTH='4096';
        CUDA_VISIBLE_DEVICES='-1'; GGML_VK_VISIBLE_DEVICES='-1'
    }
    $Saved = @{}
    $Process = $null
    $Record = $null
    try {
        try {
            foreach ($Name in $Values.Keys) {
                $Saved[$Name] = [Environment]::GetEnvironmentVariable($Name, 'Process')
                [Environment]::SetEnvironmentVariable($Name, $Values[$Name], 'Process')
            }
            $Process = Start-Process -FilePath $Executable -ArgumentList @('serve') -WorkingDirectory (Split-Path -Parent $Executable) -WindowStyle Hidden -RedirectStandardOutput $Stdout -RedirectStandardError $Stderr -PassThru
            $Record = [ordered]@{pid=$Process.Id; executable=$Executable; start_time_ticks=$Process.StartTime.ToUniversalTime().Ticks;
                endpoint='http://127.0.0.1:11434'; models=$Models; stdout=$Stdout; stderr=$Stderr; run=$Run; status='starting'}
        } finally {
            foreach ($Name in $Saved.Keys) { [Environment]::SetEnvironmentVariable($Name, $Saved[$Name], 'Process') }
        }
        $Ready = $false
        for ($Attempt = 0; $Attempt -lt 120; $Attempt++) {
            $null = Get-OwnedServer $Record
            try {
                Assert-OwnedListener $Record
                $Version = Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/version' -TimeoutSec 2
                if ($Version.version -ne '__VERSION__') { throw 'Unexpected Ollama server version.' }
                $Ready = $true
                break
            } catch { Start-Sleep -Milliseconds 500 }
        }
        if (-not $Ready) { throw 'Owned Ollama server did not become ready; inspect logs.' }
        Assert-OwnedListener $Record
        $Tags = Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/tags' -TimeoutSec 10
        $Selected = @($Tags.models | Where-Object { $_.name -eq '__MODEL_NAME__' -and ($_.digest -replace '^sha256:', '') -eq '__MANIFEST_SHA__' })
        if ($Selected.Count -ne 1) { throw 'The pinned offline model/tag digest is missing.' }
        $Show = Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:11434/api/show' -ContentType 'application/json' -Body '{"model":"__MODEL_NAME__"}' -TimeoutSec 30
        if (@($Show.capabilities) -notcontains 'tools') { throw 'The installed model does not advertise tool calling.' }
        $Warmup = '{"model":"__MODEL_NAME__","stream":false,"format":"json","keep_alive":"10m","messages":[{"role":"user","content":"Return exactly the JSON object {\"ready\":true}."}],"options":{"num_gpu":0,"num_ctx":4096,"num_predict":32,"temperature":0}}'
        $Reply = Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:11434/api/chat' -ContentType 'application/json' -Body $Warmup -TimeoutSec 120
        $Content = $Reply.message.content | ConvertFrom-Json
        if ($Content.ready -isnot [bool] -or $Content.ready -ne $true -or @($Content.PSObject.Properties).Count -ne 1) { throw 'Harmless JSON warm-up did not return ready=true.' }
        Assert-OwnedListener $Record
        $LoadedModels = Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/ps' -TimeoutSec 10
        $Resident = @($LoadedModels.models | Where-Object { $_.name -eq '__MODEL_NAME__' -and ($_.digest -replace '^sha256:', '') -eq '__MANIFEST_SHA__' })
        if ($Resident.Count -ne 1 -or @($Resident[0].PSObject.Properties.Name) -notcontains 'size_vram' -or [long]$Resident[0].size_vram -ne 0) { throw 'The loaded model is not confirmed CPU-only (size_vram must be zero).' }
        $Record.status = 'cpu_ready'
        $Record['version'] = $Version.version
        $Record['model'] = '__MODEL_NAME__'
        $Record['manifest_sha256'] = '__MANIFEST_SHA__'
        $Record['size_vram'] = [long]$Resident[0].size_vram
        $Record['warmup_ready'] = $true
        $Record | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $Run 'server_session.json') -Encoding UTF8
        $Record | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $Pointer -Encoding UTF8
        $Record | ConvertTo-Json -Depth 8
        Write-Host ('CPU OLLAMA READY. Session-only PID: ' + $Record.pid + '; logs: ' + $Run)
    } catch {
        if ($null -ne $Record) {
            $Record.status = 'failed'
            $Record['error'] = $_.Exception.Message
            $Record | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $Run 'server_session.json') -Encoding UTF8
            Stop-OwnedServer $Record
        } elseif ($null -ne $Process) {
            Write-Warning ('Startup failed before ownership could be recorded; inspect process ' + $Process.Id)
        }
        throw
    }
}
'''


AGENT = r'''param([Parameter(Mandatory)][string] $ManifestHash)
& {
    $ErrorActionPreference = 'Stop'
    Import-Module Microsoft.PowerShell.Utility -Scope Local
    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    . (Join-Path $PSScriptRoot 'KIT_COMMON.ps1')
    $Manifest = Assert-KitFiles $ManifestHash
    $Session = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'server_session.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-OwnedListener $Session
    if ($Session.status -ne 'cpu_ready' -or $Session.endpoint -ne 'http://127.0.0.1:11434' -or $Session.manifest_sha256 -ne '__MANIFEST_SHA__' -or $Session.size_vram -ne 0) { throw 'Expected this kit owned CPU-ready session.' }
    $Project = 'C:\Lab\AgentRF\agent_rf'
    $Python = Join-Path $Project '.venv\Scripts\python.exe'
    $Output = Join-Path 'C:\Lab\AgentRF\runs' ('agent-ollama-cpu-dev-' + [guid]::NewGuid().ToString('N'))
    Set-Location -LiteralPath $Project
    $Code = @'
import hashlib, importlib, json, math, sys
from pathlib import Path
sys.dont_write_bytecode = True
project, root, model, config_path, output = (Path(value).resolve() for value in sys.argv[1:6])
expected_modules = __NEW_HASHES__
def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1048576), b''): h.update(block)
    return h.hexdigest()
for name, expected in expected_modules.items():
    module = importlib.import_module('agent_rf.' + name[:-3])
    path = Path(module.__file__).resolve(strict=True)
    if path != project / 'src' / 'agent_rf' / name or digest(path) != expected:
        raise ValueError('CPU source import/hash differs: ' + name)
from agent_rf.agent import analyze_sample
from agent_rf.backends import OllamaBackend
from agent_rf.dataset import load_manifest
from agent_rf.features import MAX_FILE_BYTES, extract_features
from agent_rf.import_candidate import load_import_candidate, predict_import_candidate
from agent_rf.model import split_fingerprint
from agent_rf.tools import resolve_sample
def check_model():
    if digest(model) != '__RF_SHA__' or digest(model.with_suffix('.json')) != '__META_SHA__':
        raise ValueError('The fixed trusted candidate artifact/metadata changed')
check_model()  # Before the first trusted joblib load.
split = root / 'e2_split.csv'
split_hash = digest(split)
rows = load_manifest(split)
if split_fingerprint(rows) != '__SPLIT_FP__':
    raise ValueError('The approved split fingerprint changed')
dev = [row for row in rows if row.get('split_role') == 'dev' and row.get('label_status') == 'approved']
if len(dev) != 45 or sum(row.get('split_role') == 'test' for row in rows) != 95:
    raise ValueError('Expected the original 45 DEV / 95 held-out metadata rows')
case = next((row for row in dev if row['sample_id'] == 's-__CASE_SHA__'), None)
if case is None or case['sha256'] != '__CASE_SHA__' or case['label'] != '1':
    raise ValueError('The fixed case is not the registered approved DEV SHA')
sample = resolve_sample(Path(case['relative_path']), root)
def check_sample():
    if not sample.is_file() or sample.stat().st_size > MAX_FILE_BYTES or digest(sample) != '__CASE_SHA__':
        raise ValueError('The fixed DEV source hash/size changed')
check_sample()
bundle = load_import_candidate(model)
metadata = bundle['metadata']
if (metadata['model_id'] != 'rf-import-candidate-33538d8ba82b4f48961d18b6d2f111d2'
        or metadata['schema_version'] != 'features_v2_import_presence_v1'
        or metadata['status'] != 'candidate_not_frozen' or len(metadata['feature_names']) != 56
        or metadata['split_fingerprint'] != '__SPLIT_FP__'
        or set(metadata['train_sample_ids']) != {row['sample_id'] for row in dev}):
    raise ValueError('The selected candidate contract differs')
config = json.loads(config_path.read_text(encoding='utf-8-sig'))
settings = config['ollama']
if (config.get('backend') != 'ollama' or settings != {'url':'http://127.0.0.1:11434', 'model':'__MODEL_NAME__',
        'mode':'tools', 'timeout_seconds':120, 'cpu_only':True} or config.get('max_steps') != 6):
    raise ValueError('Expected the bounded loopback-only CPU configuration')
backend = OllamaBackend(settings['url'], settings['model'], mode=settings['mode'], timeout=settings['timeout_seconds'], cpu_only=True)
measured = extract_features(sample, expected_sha256='__CASE_SHA__')
if measured['status'] != 'ok': raise ValueError('Fixed DEV PE measurement failed')
direct = predict_import_candidate(bundle, sample, measured)
if output.exists() or any(output.is_relative_to(path) for path in (project, root, model.parent)):
    raise ValueError('Use a fresh run outside project/samples/model')
output.mkdir(parents=True, exist_ok=False)
report = analyze_sample(sample, root, model, output / 'agent', backend=backend, max_steps=6,
                        tool_config=config.get('tools'), domain=metadata['domain'])
check_sample(); check_model()
if digest(split) != split_hash: raise ValueError('Split metadata changed during this run')
prediction = report.get('prediction')
if (report.get('sha256') != '__CASE_SHA__' or not isinstance(prediction, dict)
        or {key: value for key, value in prediction.items() if key != 'rf_score'} != {key: value for key, value in direct.items() if key != 'rf_score'}
        or not math.isclose(prediction['rf_score'], direct['rf_score'], rel_tol=0, abs_tol=1e-12)
        or report.get('rf_schema_version') != metadata['schema_version'] or report.get('rf_feature_count') != 56):
    raise ValueError('Agent modified the candidate RF prediction or schema')
trace_path = output / 'agent' / 'agent_trace.jsonl'
trace = [json.loads(line) for line in trace_path.read_text(encoding='utf-8').splitlines() if line]
actions = [entry for entry in trace if entry.get('event') == 'action']
selected_tools = [entry['tool'] for entry in report['observations'] if entry['source'] == 'agent']
summary = {'output':str(output), 'status':'dev_in_sample_live_ollama_run', 'workflow_status':report['status'],
    'backend':'ollama', 'ollama_model':'__MODEL_NAME__', 'cpu_only_requested':True,
    'registered_sample_id':case['sample_id'], 'sha256':case['sha256'],
    'rf_model_id':metadata['model_id'], 'rf_schema_version':metadata['schema_version'], 'rf_feature_count':56,
    'rf_prediction':prediction, 'agent_selected_tools':selected_tools, 'agent_actions':actions,
    'immediate_finish':bool(actions and actions[0]['tool'] == 'finish'), 'claims':report['claims'], 'errors':report['errors'],
    'report_directory':str(output / 'agent'), 'held_out_sources_opened':0,
    'limitations':['One approved DEV training case: functional live-backend run, no accuracy estimate.',
                  'Immediate finish or no analyzer selection is recorded, not described as a full ReAct tool cycle.',
                  'RF output is immutable; SLM claims are separate from the model and ground truth.',
                  'No sample execution, RF fitting, freeze, threshold change, label changes or held-out evaluation.']}
(output / 'live_summary.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
print(json.dumps(summary, indent=2))
if report['status'] != 'completed': raise SystemExit(1)
'@
    try {
        $Code | & $Python -B -u - $Project '__DATA_ROOT__' '__RF_MODEL__' (Join-Path $PSScriptRoot 'config\agent.ollama.cpu.example.json') $Output
        if ($LASTEXITCODE -ne 0) { throw ('Live CPU Agent requires review. Preserve reports at ' + $Output) }
        Assert-OwnedListener $Session
        $Resident = Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/ps' -TimeoutSec 10
        $Selected = @($Resident.models | Where-Object { $_.name -eq '__MODEL_NAME__' -and ($_.digest -replace '^sha256:', '') -eq '__MANIFEST_SHA__' })
        if ($Selected.Count -ne 1 -or @($Selected[0].PSObject.Properties.Name) -notcontains 'size_vram' -or [long]$Selected[0].size_vram -ne 0) { throw 'CPU residency was not preserved.' }
        Write-Host ('LIVE CPU AGENT DEV RUN RECORDED: ' + $Output)
        Write-Host ('Session-only Ollama remains on loopback; owned PID: ' + $Session.pid)
    } catch {
        Stop-OwnedServer $Session
        throw
    }
}
'''


EXTRACT = r'''import hashlib, json, shutil, stat, sys, zipfile
from pathlib import Path, PurePosixPath
archive, destination = Path(sys.argv[1]), Path(sys.argv[2])
expected = __EXPECTED_FILES__
def digest(stream):
    value = hashlib.sha256()
    for block in iter(lambda: stream.read(1048576), b''): value.update(block)
    return value.hexdigest()
if destination.exists(): raise FileExistsError('Use a fresh kit directory')
with archive.open('rb') as stream:
    if digest(stream) != '__ZIP_HASH__': raise ValueError('ZIP checksum differs')
with zipfile.ZipFile(archive) as zipped:
    members = zipped.infolist()
    if len(members) != len(expected) or {member.filename for member in members} != set(expected):
        raise ValueError('Unexpected or duplicate ZIP members')
    required = sum(record['size'] for record in expected.values()) + 1073741824
    if shutil.disk_usage(destination.parent).free < required: raise ValueError('Insufficient free space before extraction')
    for member in members:
        path = PurePosixPath(member.filename)
        if (path.is_absolute() or '..' in path.parts or ':' in member.filename or '\\' in member.filename
                or member.is_dir() or stat.S_ISLNK(member.external_attr >> 16)
                or member.file_size != expected[member.filename]['size']):
            raise ValueError('Unsafe ZIP member or size')
        with zipped.open(member) as stream:
            if digest(stream) != expected[member.filename]['sha256']: raise ValueError('Member checksum differs before extraction')
    destination.mkdir(exist_ok=False)
    for member in members:
        target = destination / member.filename
        target.parent.mkdir(parents=True, exist_ok=True)
        with zipped.open(member) as source, target.open('xb') as target_stream:
            shutil.copyfileobj(source, target_stream, 1048576)
        with target.open('rb') as stream:
            if digest(stream) != expected[member.filename]['sha256']: raise ValueError('Extracted checksum differs')
print(str(destination))
'''


def build(runtime_root, models_root, output_dir):
    """Write one fresh ZIP, external launcher and checksum; execute no vendor code."""
    runtime, models, output = (Path(value).absolute() for value in (runtime_root, models_root, output_dir))
    targets = [output / PACKAGE, output / LAUNCHER, output / (PACKAGE + ".sha256")]
    if any(path.exists() for path in targets):
        raise FileExistsError("Preserve the existing package/launcher/checksum")
    _require(all(not output.is_relative_to(root) for root in (runtime, models)), "Output must be outside vendor sources")
    files, records = {}, {}

    def add(name, source=None, raw=None, stored=False):
        _name(name)
        _require(name not in files, "Duplicate package member")
        if source is not None:
            source = _file(source)
            record = {"size": source.stat().st_size, "sha256": digest(source)}
        else:
            _require(isinstance(raw, bytes), "Expected byte payload")
            record = {"size": len(raw), "sha256": _sha(raw)}
        files[name], records[name] = (source, raw, stored), record

    provenance_path = _file(runtime.parent / "cpu_runtime_provenance.json")
    provenance = json.loads(provenance_path.read_text(encoding="utf-8-sig"))
    _require(provenance.get("release") == "v" + VERSION and provenance.get("upstream_sha256") == UPSTREAM_SHA256,
             "Runtime provenance does not match the pinned official release")
    declared = {item["path"]: item for item in provenance["files"]}
    actual = {path.relative_to(runtime).as_posix() for path in runtime.rglob("*") if path.is_file()}
    _require(actual == set(declared) and "ollama.exe" in actual and "LICENSE" in actual
             and "lib/ollama/ggml-cpu-x64.dll" in actual, "Runtime file set/license differs from the verified CPU subset")
    for name in sorted(actual):
        _require(name in {"ollama.exe", "LICENSE"} or (name.startswith("lib/ollama/") and len(PurePosixPath(name).parts) == 3),
                 "CPU kit cannot contain GPU directories or unrelated executables")
        add("runtime/" + name, source=runtime / name)
        _require(records["runtime/" + name] == {"size": declared[name]["size"], "sha256": declared[name]["sha256"]},
                 "Runtime member differs from verified provenance: " + name)
    add("licenses/Ollama_LICENSE", source=runtime / "LICENSE")
    add("provenance/runtime.json", source=provenance_path)
    native_manifest = models / "manifests/registry.ollama.ai/library/qwen2.5/3b-instruct"
    raw_manifest = _file(native_manifest).read_bytes()
    _require(_sha(raw_manifest) == MANIFEST_SHA256, "Model manifest differs from the pinned official tag")
    manifest = json.loads(raw_manifest)
    _require(manifest.get("schemaVersion") == 2 and isinstance(manifest.get("layers"), list), "Invalid model manifest")
    descriptors = [manifest.get("config"), *manifest["layers"]]
    model_files = {native_manifest.relative_to(models).as_posix()}
    add("models/" + native_manifest.relative_to(models).as_posix(), source=native_manifest)
    license_count = 0
    for item in descriptors:
        _require(isinstance(item, dict) and re.fullmatch(r"sha256:[0-9a-f]{64}", item.get("digest", ""))
                 and type(item.get("size")) is int and item["size"] > 0, "Invalid model blob descriptor")
        name = "blobs/" + item["digest"].replace(":", "-")
        _require(name not in model_files, "Duplicate model blob descriptor")
        model_files.add(name)
        add("models/" + name, source=models / name, stored=True)
        _require(records["models/" + name] == {"size": item["size"], "sha256": item["digest"][7:]},
                 "Model blob hash/size differs")
        if item.get("mediaType") == "application/vnd.ollama.image.license":
            license_count += 1
            add("licenses/Qwen_MODEL_LICENSE" + ("" if license_count == 1 else str(license_count)), source=models / name)
    _require(license_count > 0 and sum(item.get("mediaType") == "application/vnd.ollama.image.model" for item in descriptors) == 1,
             "Expected one model GGUF and its official license")
    _require({path.relative_to(models).as_posix() for path in models.rglob("*") if path.is_file()} == model_files,
             "Unexpected files in the selected offline model store")
    model_provenance = _file(models.parent / "download_provenance.json")
    add("provenance/model.json", source=model_provenance)
    module_hashes = {}
    for name in MODULES:
        raw = (REPO / "src/agent_rf" / name).read_bytes()
        compile(raw, name, "exec")
        module_hashes[name] = _sha(raw)
        add("payload/" + name, raw=raw)
    config = (REPO / "config/agent.ollama.cpu.example.json").read_bytes()
    settings = json.loads(config)["ollama"]
    _require(settings.get("cpu_only") is True and settings.get("url") == "http://127.0.0.1:11434"
             and settings.get("model") == MODEL_NAME, "CPU example config differs from the offline target")
    add("config/agent.ollama.cpu.example.json", raw=config)
    replacements = {"__NEW_HASHES__": repr(module_hashes), "__OLD_HASHES__": repr(OLD_HASHES), "__VERSION__": VERSION,
                    "__MODEL_NAME__": MODEL_NAME, "__MANIFEST_SHA__": MANIFEST_SHA256, "__RF_SHA__": MODEL_SHA256,
                    "__META_SHA__": METADATA_SHA256, "__RF_MODEL__": MODEL, "__DATA_ROOT__": DATA_ROOT,
                    "__SPLIT_FP__": SPLIT_FINGERPRINT, "__CASE_SHA__": CASE_SHA256}
    def render(template):
        for key, value in replacements.items(): template = template.replace(key, value)
        return template
    add("KIT_COMMON.ps1", raw=COMMON.encode("utf-8-sig"))
    for name, template in zip(SCRIPTS, (UPDATE, SERVER, AGENT)):
        add(name, raw=render(template).encode("utf-8-sig"))
    record = {"schema": "agentrf_ollama_cpu_offline_kit_v1", "runtime_version": VERSION, "runtime_upstream_url": UPSTREAM_URL,
              "runtime_upstream_sha256": UPSTREAM_SHA256, "model": MODEL_NAME, "model_manifest_sha256": MANIFEST_SHA256,
              "created_at_utc": datetime.now(timezone.utc).isoformat(), "module_hashes": module_hashes, "old_module_hashes": OLD_HASHES,
              "native_execution_on_host": False, "files": [{"path": name, **values} for name, values in sorted(records.items())]}
    manifest_bytes = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8")
    add("FILE_MANIFEST.json", raw=manifest_bytes)
    manifest_hash = _sha(manifest_bytes)
    output.mkdir(parents=True, exist_ok=True)
    required = sum(item["size"] for item in records.values()) + 268435456
    _require(shutil.disk_usage(output).free >= required, "Insufficient package-output free space")
    with TemporaryDirectory(prefix=".ollama-cpu-build-", dir=output) as temporary:
        staged = Path(temporary) / PACKAGE
        with zipfile.ZipFile(staged, "x", allowZip64=True) as archive:
            for name, (source, raw, stored) in sorted(files.items()):
                method = zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED
                if source is None:
                    archive.writestr(name, raw, compress_type=method)
                else:
                    archive.write(source, arcname=name, compress_type=method)
                    _require(source.stat().st_size == records[name]["size"] and digest(source) == records[name]["sha256"],
                             "Vendor/source bytes changed while packaging")
        package_hash = digest(staged)
        extraction = EXTRACT.replace("__EXPECTED_FILES__", repr(records)).replace("__ZIP_HASH__", package_hash)
        launcher = r'''& {
    $ErrorActionPreference = 'Stop'
    Import-Module Microsoft.PowerShell.Utility -Scope Local
    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $Python = 'C:\Lab\AgentRF\agent_rf\.venv\Scripts\python.exe'
    $Archive = 'C:\Lab\AgentRF\__PACKAGE__'
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $Archive).Hash.ToLowerInvariant() -ne '__ZIP_HASH__') { throw 'ZIP checksum differs; preserve it and copy the original kit.' }
    $Stage = Join-Path 'C:\Lab\AgentRF' ('ollama-cpu-kit-' + [guid]::NewGuid().ToString('N'))
    $Code = @'
__EXTRACT__
'@
    $Code | & $Python -B -u - $Archive $Stage
    if ($LASTEXITCODE -ne 0) { throw 'Kit disk/hash/extraction verification failed; no vendor executable was started.' }
    $Shell = if ([Environment]::Is64BitProcess) { Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe' } else { Join-Path $env:WINDIR 'Sysnative\WindowsPowerShell\v1.0\powershell.exe' }
    foreach ($Name in @(__STAGES__)) {
        Write-Host ('RUNNING: ' + $Name)
        & $Shell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Stage $Name) -ManifestHash '__MANIFEST_HASH__'
        if ($LASTEXITCODE -ne 0) { throw ('Stopped at ' + $Name + '. Preserve all run logs and reports.') }
    }
}
'''.replace("__PACKAGE__", PACKAGE).replace("__ZIP_HASH__", package_hash).replace("__EXTRACT__", extraction.rstrip()).replace(
            "__STAGES__", ", ".join(repr(name) for name in SCRIPTS)).replace("__MANIFEST_HASH__", manifest_hash)
        staged_launcher = Path(temporary) / LAUNCHER
        staged_launcher.write_text(launcher, encoding="utf-8-sig")
        checksum = Path(temporary) / (PACKAGE + ".sha256")
        checksum.write_text(package_hash + "  " + PACKAGE + "\n", encoding="ascii")
        if any(path.exists() for path in targets): raise FileExistsError("Output appeared during packaging; preserved")
        staged.rename(targets[0])
        staged_launcher.rename(targets[1])
        checksum.rename(targets[2])
    return {"package": str(targets[0]), "bytes": targets[0].stat().st_size, "sha256": package_hash,
            "launcher": str(targets[1]), "launcher_sha256": digest(targets[1]), "manifest_sha256": manifest_hash,
            "file_count": len(records), "module_hashes": module_hashes, "stages": list(SCRIPTS)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("runtime_root", "models_root", "output_dir"): parser.add_argument(argument, type=Path)
    arguments = parser.parse_args()
    print(json.dumps(build(arguments.runtime_root, arguments.models_root, arguments.output_dir), indent=2))
