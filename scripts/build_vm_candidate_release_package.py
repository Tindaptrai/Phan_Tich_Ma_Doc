"""Build the small, offline RF release-readiness kit; Stage 1 never opens test."""

import hashlib
import json
import zipfile
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
PACKAGE = 'AgentRF_candidate_release_20261123.zip'
LAUNCHER = 'CHUAN_BI_DONG_BANG_RF_CANDIDATE.txt'
MODEL = r'C:\Lab\AgentRF\runs\rf-import-candidate-6e179a4e5aa941f9a07ddbc6de523881\rf_import_candidate.joblib'
MODEL_SHA = 'e99b58b5ef1dd765417927191d26ddf84884cd1387f4be1d75914cf4d47e1756'
META_SHA = 'f8821204e9f97060dd96c24df8de437d33d4d146847583887ee23459cea4dee6'
DATA_ROOT = r'C:\Lab\AgentRF\datasets\reviewed-2618e2f8fee342dcb2a8d4f6b34b5ec4\dataset'
EXISTING = ('agent.py', 'backends.py', 'cli.py', 'dataset.py', 'features.py', 'import_candidate.py', 'model.py', 'tools.py')


VERIFY = r'''    $ErrorActionPreference = 'Stop'
    Import-Module Microsoft.PowerShell.Utility -Scope Local
    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $ManifestPath = Join-Path $PSScriptRoot 'FILE_MANIFEST.json'
    if ((Get-FileHash -LiteralPath $ManifestPath -Algorithm SHA256).Hash.ToLowerInvariant() -ne $ManifestHash) { throw 'Release manifest checksum differs.' }
    $Manifest = Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($Item in $Manifest.files) {
        if ($Item.path -match '(^|/)\.\.(/|$)|[:\\]' -or $Item.path.StartsWith('/')) { throw 'Unsafe release member.' }
        $File = Join-Path $PSScriptRoot $Item.path
        $Info = Get-Item -LiteralPath $File -Force
        if ($Info.PSIsContainer -or ($Info.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $Info.Length -ne $Item.size) { throw ('Release member type/size differs: ' + $Item.path) }
        if ((Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLowerInvariant() -ne $Item.sha256) { throw ('Release member checksum differs: ' + $Item.path) }
    }
    $Project = 'C:\Lab\AgentRF\agent_rf'
    $Python = Join-Path $Project '.venv\Scripts\python.exe'
    Set-Location -LiteralPath $Project
'''


PREPARE = r'''param([Parameter(Mandatory)][string] $ManifestHash)
& {
__VERIFY__
    & $Python -B -u (Join-Path $PSScriptRoot 'helpers\install_candidate_release.py') $Project $PSScriptRoot $ManifestHash
    if ($LASTEXITCODE -ne 0) { throw 'Release module installation failed; local edits preserved.' }
    $Output = Join-Path 'C:\Lab\AgentRF\runs' ('candidate-release-' + [guid]::NewGuid().ToString('N'))
    & $Python -B -u (Join-Path $PSScriptRoot 'helpers\candidate_release.py') prepare --model '__MODEL__' --split '__DATA_ROOT__\e2_split.csv' --config (Join-Path $PSScriptRoot 'config\agent.ollama.schema.cpu.example.json') --review (Join-Path $PSScriptRoot 'review\DANH_GIA_HAI_VONG_AGENT.md') --output $Output --model-sha256 '__MODEL_SHA__' --metadata-sha256 '__META_SHA__'
    if ($LASTEXITCODE -ne 0) { throw ('Candidate readiness failed; preserve output/console: ' + $Output) }
    Write-Host ('CANDIDATE RELEASE PREPARED: ' + $Output)
    Write-Host 'Stage 1 ended. No held-out source was opened. Paste the result JSON into chat.'
}
'''


EVALUATE = r'''param(
    [Parameter(Mandatory)][string] $ManifestHash,
    [Parameter(Mandatory)][string] $RecordPath,
    [Parameter(Mandatory)][string] $RecordSha256,
    [switch] $IncludeTest
)
& {
__VERIFY__
    if (-not $IncludeTest) { throw 'Explicit -IncludeTest is required to open the 95 test sources.' }
    & $Python -B -u (Join-Path $PSScriptRoot 'helpers\candidate_release.py') evaluate --record $RecordPath --record-sha256 $RecordSha256 --data-root '__DATA_ROOT__' --include-test
    if ($LASTEXITCODE -ne 0) { throw 'Evaluation requires review. Preserve the one-attempt directory and all partial outputs.' }
    Write-Host 'RF evaluation report recorded. Inspect coverage/errors before interpreting metrics.'
}
'''


EXTRACT = r'''import hashlib, json, stat, sys, zipfile
from pathlib import Path, PurePosixPath
archive, output = (Path(value) for value in sys.argv[1:3])
expected = __EXPECTED__
if hashlib.sha256(archive.read_bytes()).hexdigest() != '__ZIP_SHA__':
    raise ValueError('Release ZIP checksum differs')
if output.exists(): raise FileExistsError('Preserve existing kit')
with zipfile.ZipFile(archive) as zipped:
    members = zipped.infolist()
    if len(members) != len(expected) or {m.filename for m in members} != set(expected):
        raise ValueError('Unexpected/duplicate members')
    content = {}
    for member in members:
        p = PurePosixPath(member.filename)
        if (p.is_absolute() or '..' in p.parts or ':' in member.filename or '\\' in member.filename
                or member.is_dir() or stat.S_ISLNK(member.external_attr >> 16)
                or member.file_size != expected[member.filename]['size']):
            raise ValueError('Unsafe member')
        raw = zipped.read(member)
        if hashlib.sha256(raw).hexdigest() != expected[member.filename]['sha256']:
            raise ValueError('Member checksum differs')
        content[member.filename] = raw
    output.mkdir(parents=False, exist_ok=False)
    for name, raw in content.items():
        target = output / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open('xb') as stream: stream.write(raw)
        if target.read_bytes() != raw: raise ValueError('Extracted member differs')
print(output)
'''


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def build(output_dir):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    archive, launcher = output_dir / PACKAGE, output_dir / LAUNCHER
    if archive.exists() or launcher.exists():
        raise FileExistsError('Preserve published release package/launcher')
    def render(value):
        for old, new in {'__VERIFY__': VERIFY.rstrip(), '__MODEL__': MODEL, '__DATA_ROOT__': DATA_ROOT,
                         '__MODEL_SHA__': MODEL_SHA, '__META_SHA__': META_SHA}.items():
            value = value.replace(old, new)
        return value.encode('utf-8-sig')
    files = {
        '01_CHUAN_BI_RELEASE.ps1': render(PREPARE),
        '02_CHAM_TEST_RF.ps1': render(EVALUATE),
        'payload/candidate_evaluation.py': (REPO / 'src/agent_rf/candidate_evaluation.py').read_bytes(),
        'helpers/candidate_release.py': (REPO / 'scripts/candidate_release.py').read_bytes(),
        'helpers/install_candidate_release.py': (REPO / 'scripts/install_candidate_release.py').read_bytes(),
        'config/agent.ollama.schema.cpu.example.json': (REPO / 'config/agent.ollama.schema.cpu.example.json').read_bytes(),
        'review/DANH_GIA_HAI_VONG_AGENT.md': (REPO / 'docs/DANH_GIA_HAI_VONG_AGENT.md').read_bytes(),
        'PROTOCOL.md': (REPO / 'docs/VM_CANDIDATE_RELEASE.md').read_bytes(),
    }
    for name, raw in files.items():
        if name.endswith('.py'): compile(raw, name, 'exec')
    records = {name: {'size': len(raw), 'sha256': sha(raw)} for name, raw in files.items()}
    manifest = {'schema': 'agentrf_candidate_release_kit_v1',
        'existing_module_hashes': {name: sha((REPO / 'src/agent_rf' / name).read_bytes()) for name in EXISTING},
        'files': [{'path': name, **item} for name, item in sorted(records.items())]}
    raw = (json.dumps(manifest, indent=2, sort_keys=True) + '\n').encode()
    manifest_sha = sha(raw)
    files['FILE_MANIFEST.json'] = raw
    records['FILE_MANIFEST.json'] = {'size': len(raw), 'sha256': manifest_sha}
    with zipfile.ZipFile(archive, 'x', compression=zipfile.ZIP_DEFLATED) as zipped:
        for name, raw in files.items(): zipped.writestr(name, raw)
    archive_sha = sha(archive.read_bytes())
    extract = EXTRACT.replace('__EXPECTED__', repr(records)).replace('__ZIP_SHA__', archive_sha)
    block = r'''& {
    $ErrorActionPreference = 'Stop'
    Import-Module Microsoft.PowerShell.Utility -Scope Local
    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $Python = 'C:\Lab\AgentRF\agent_rf\.venv\Scripts\python.exe'
    $Archive = 'C:\Lab\AgentRF\__PACKAGE__'
    if ((Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash.ToLowerInvariant() -ne '__ZIP_SHA__') { throw 'Release ZIP checksum differs. Copy the original ZIP.' }
    $Kit = Join-Path 'C:\Lab\AgentRF' ('candidate-release-kit-' + [guid]::NewGuid().ToString('N'))
    $Code = @'
__EXTRACT__
'@
    $Code | & $Python -B -u - $Archive $Kit
    if ($LASTEXITCODE -ne 0) { throw 'Release kit extraction failed.' }
    $Shell = if ([Environment]::Is64BitProcess) { Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe' } else { Join-Path $env:WINDIR 'Sysnative\WindowsPowerShell\v1.0\powershell.exe' }
    & $Shell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Kit '01_CHUAN_BI_RELEASE.ps1') -ManifestHash '__MANIFEST_SHA__'
    if ($LASTEXITCODE -ne 0) { throw 'Stage 1 needs review. Preserve console and release files.' }
}
'''.replace('__PACKAGE__', PACKAGE).replace('__ZIP_SHA__', archive_sha).replace('__EXTRACT__', extract.rstrip()).replace('__MANIFEST_SHA__', manifest_sha)
    launcher.write_text(block, encoding='utf-8-sig')
    return {'package': str(archive), 'bytes': archive.stat().st_size, 'sha256': archive_sha,
            'manifest_sha256': manifest_sha, 'launcher': str(launcher), 'launcher_sha256': sha(launcher.read_bytes()),
            'member_count': len(files)}


if __name__ == '__main__':
    print(json.dumps(build(REPO.parent / 'outputs'), indent=2))
