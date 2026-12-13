"""Prepare one benign DEV check by deriving the already-tested guest runner.

No model, sample, analyzer or Ollama binary is opened by this host builder.
"""

from pathlib import Path


PREPARE = r'''import hashlib, json, stat, sys
from pathlib import Path, PurePosixPath
source, destination = (Path(value) for value in sys.argv[1:3])
parent_hash = 'ec5f0a81e787ccf7ac7ae3b4f4d36ee91f8d49c9b7c480198e59fcf27f766a34'
raw_manifest = (source / 'FILE_MANIFEST.json').read_bytes()
if hashlib.sha256(raw_manifest).hexdigest() != parent_hash:
    raise ValueError('Original schema manifest changed')
manifest = json.loads(raw_manifest)
verified = {}
for item in manifest['files']:
    name = item['path']
    relative = PurePosixPath(name)
    if not name or relative.is_absolute() or '..' in relative.parts or ':' in name or '\\' in name or name in verified:
        raise ValueError('Unsafe or duplicate source member')
    path = source / name
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400 or info.st_size != item['size']:
        raise ValueError('Source member type/size changed: ' + name)
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != item['sha256']:
        raise ValueError('Source member checksum changed: ' + name)
    verified[name] = raw
runner_name = '02_CHAY_AGENT_SCHEMA_DEV.ps1'
original = verified[runner_name].decode('utf-8-sig')
changes = [
    ('2b18c3d08b005ea2663934123c303fa043c2961f6d14f7291204f556b1751ef7',
     'b63e053ca2a1800517a3e08076660c61a40f4e80c77147f152e4b24392e820d3', 5),
    ("case['label'] != '1'", "case['label'] != '0'", 1),
    ("'agent-schema-dev-'", "'agent-schema-benign-dev-'", 1),
    ("'status':'dev_in_sample_schema_live_run'", "'status':'dev_in_sample_schema_benign_live_run'", 1),
    ('LIVE SCHEMA AGENT DEV RUN RECORDED', 'LIVE SCHEMA BENIGN DEV RUN RECORDED', 1),
]
derived = original
for old, new, count in changes:
    if derived.count(old) != count:
        raise ValueError('Original runner boundary changed: ' + old)
    derived = derived.replace(old, new)
files = {name: verified[name] for name in (
    'KIT_COMMON.ps1', 'config/agent.ollama.schema.cpu.example.json',
    'helpers/capture_ollama_transport.py', 'helpers/diagnose_ollama_action.py')}
files[runner_name] = derived.encode('utf-8-sig')
selection = {
    'kind': 'one_preselected_approved_benign_dev_functional_check',
    'parent_manifest_sha256': parent_hash,
    'original_runner_sha256': hashlib.sha256(verified[runner_name]).hexdigest(),
    'registered_sha256': changes[0][1], 'expected_manifest_label': '0',
    'changes': [{'old': old, 'new': new, 'occurrences': count} for old, new, count in changes],
    'limits': ['No prompt, model, policy, threshold or tool configuration changes.',
               'One DEV training case; no accuracy estimate or test evaluation.',
               'Labels and file names are not added to model context.']}
files['selection.json'] = (json.dumps(selection, indent=2) + '\n').encode()
new_manifest = {'schema': 'agentrf_benign_dev_operational_v1',
    'parent_manifest_sha256': parent_hash, 'module_hashes': manifest['module_hashes'],
    'files': [{'path': name, 'size': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
              for name, raw in sorted(files.items())]}
raw = (json.dumps(new_manifest, indent=2, sort_keys=True) + '\n').encode()
files['FILE_MANIFEST.json'] = raw
if destination.exists():
    raise FileExistsError('Preserve the existing derived check directory')
destination.mkdir(parents=False, exist_ok=False)
for name, content in files.items():
    path = destination / name
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(content)
    if path.read_bytes() != content:
        raise ValueError('Derived member verification failed: ' + name)
print(hashlib.sha256(raw).hexdigest())
'''


BLOCK = r'''& {
    $ErrorActionPreference = 'Stop'
    Import-Module Microsoft.PowerShell.Utility -Scope Local
    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $Python = 'C:\Lab\AgentRF\agent_rf\.venv\Scripts\python.exe'
    $SourceKit = 'C:\Lab\AgentRF\live-review-kit-77291378fcf1423c8bf5ec651165e121'
    $DerivedKit = Join-Path 'C:\Lab\AgentRF' ('schema-benign-dev-kit-' + [guid]::NewGuid().ToString('N'))
    $Code = @'
__PREPARE__
'@
    $DerivedManifestHash = $Code | & $Python -B -u - $SourceKit $DerivedKit
    if ($LASTEXITCODE -ne 0) { throw 'Preparation failed. Preserve the error above.' }
    if ([string]$DerivedManifestHash -notmatch '^[0-9a-f]{64}$') { throw 'Unexpected preparation result.' }
    Write-Host ('BENIGN DEV CHECK KIT: ' + $DerivedKit)
    $Shell = if ([Environment]::Is64BitProcess) {
        Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    } else {
        Join-Path $env:WINDIR 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    }
    & $Shell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $DerivedKit '02_CHAY_AGENT_SCHEMA_DEV.ps1') -ManifestHash $DerivedManifestHash
    if ($LASTEXITCODE -ne 0) { throw 'Benign DEV check needs review. Preserve console and run reports; do not retry automatically.' }
}
'''


def build(destination: Path) -> None:
    with destination.open('x', encoding='utf-8-sig', newline='\r\n') as stream:
        stream.write(BLOCK.replace('__PREPARE__', PREPARE.rstrip()))


if __name__ == '__main__':
    target = Path(__file__).resolve().parents[2] / 'outputs/CHAY_AGENT_SCHEMA_BENIGN_DEV.txt'
    build(target)
    print(target)
