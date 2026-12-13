"""Build a small guest update; reuse the pinned CPU model and owned server."""

import hashlib
import importlib.util
import json
import re
import zipfile
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('cpu_kit_builder', REPO / 'scripts/build_vm_ollama_cpu_package.py')
cpu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cpu)
PACKAGE = 'AgentRF_live_review_update.zip'
LAUNCHER = 'CHAY_CAP_NHAT_VONG_REVIEW.txt'
CPU_KIT = r'C:\Lab\AgentRF\ollama-cpu-kit-9af854af141e4f028cb54e658e4142d7'
CPU_MANIFEST = '482dd42351f252b48c718b6bccadb93cbe7cccc512229f33fe1f21fa9275887c'
OLD = {'backends.py': 'ee52dde9cedcc724ca6da3d760c72ede8c8eb408c6a98608ee99589bd2193fe5',
       'agent.py': '31905545d656dbadd19ecd6648e52c6fe8cf06b9c5f7626f0b6a8b095aa6bdd7'}
STAGES = ('01_CAP_NHAT_VONG_REVIEW.ps1', '02_CHAY_LAI_REVIEW_DEV.ps1')
RUN_PREFIX = 'agent-ollama-review-dev-'
SUMMARY_STATUS = 'dev_in_sample_live_ollama_review_run'
SUCCESS_LINE = 'LIVE AGENT REVIEW DEV RUN RECORDED'
FRESH_EXTRA = ''
EXTRA_FILES = {}
RUNNER_TRANSFORM = None


SESSION = r'''    $CpuKit = '__CPU_KIT__'
    $CpuManifestHash = '__CPU_MANIFEST__'
    $CpuManifestPath = Join-Path $CpuKit 'FILE_MANIFEST.json'
    if ((Get-FileHash -LiteralPath $CpuManifestPath -Algorithm SHA256).Hash.ToLowerInvariant() -ne $CpuManifestHash) { throw 'Original CPU kit manifest changed.' }
    $CpuManifest = Get-Content -LiteralPath $CpuManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($Item in $CpuManifest.files) {
        if ($Item.path -match '(^|/)\.\.(/|$)|[:\\]' -or $Item.path.StartsWith('/')) { throw 'Unsafe CPU kit member.' }
        $Path = Join-Path $CpuKit $Item.path
        $Info = Get-Item -LiteralPath $Path -Force
        if ($Info.PSIsContainer -or ($Info.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $Info.Length -ne $Item.size) { throw ('CPU kit type/size changed: ' + $Item.path) }
        if ($Info.Length -ge 67108864) { Write-Host ('Verifying original model: ' + $Item.path) }
        if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $Item.sha256) { throw ('CPU kit checksum changed: ' + $Item.path) }
    }
    $Pointer = Join-Path $CpuKit 'server_session.json'
    $Session = $null
    $ServerIsLive = $false
    if (Test-Path -LiteralPath $Pointer) {
        $Session = Get-Content -LiteralPath $Pointer -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($Session.executable -ine (Join-Path $CpuKit 'runtime\ollama.exe') -or $Session.models -ine (Join-Path $CpuKit 'models') -or $Session.endpoint -ne 'http://127.0.0.1:11434' -or $Session.manifest_sha256 -ne '__MANIFEST_SHA__' -or $Session.status -ne 'cpu_ready') { throw 'Unrecognized old CPU session; preserve it.' }
        try { Assert-OwnedListener $Session; $ServerIsLive = $true } catch {
            if (@([Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() | Where-Object Port -eq 11434).Count -ne 0) { throw 'Another process owns port 11434; no process was stopped.' }
            $OldProcess = Get-Process -Id ([int]$Session.pid) -ErrorAction SilentlyContinue
            if ($null -ne $OldProcess -and $OldProcess.Path -ieq $Session.executable -and $OldProcess.StartTime.ToUniversalTime().Ticks -eq [long]$Session.start_time_ticks) { throw 'Recorded server still runs without its expected listener; inspect logs.' }
            $History = Join-Path $CpuKit ('server_session.previous-' + [guid]::NewGuid().ToString('N') + '.json')
            Move-Item -LiteralPath $Pointer -Destination $History -ErrorAction Stop
            Write-Host ('Preserved ended session: ' + $History)
        }
    }
    if (-not $ServerIsLive) {
        $Shell = if ([Environment]::Is64BitProcess) { Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe' } else { Join-Path $env:WINDIR 'Sysnative\WindowsPowerShell\v1.0\powershell.exe' }
        & $Shell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $CpuKit '02_KHOI_DONG_OLLAMA_CPU.ps1') -ManifestHash $CpuManifestHash
        if ($LASTEXITCODE -ne 0) { throw 'CPU server start failed; preserve original server logs.' }
        $Session = Get-Content -LiteralPath $Pointer -Raw -Encoding UTF8 | ConvertFrom-Json
    }
    Assert-OwnedListener $Session
    $Version = Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/version' -TimeoutSec 10
    if ($Version.version -ne '__VERSION__') { throw 'Owned CPU server version differs.' }
'''


def build(output_dir):
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    targets = [output / PACKAGE, output / LAUNCHER]
    if any(p.exists() for p in targets):
        raise FileExistsError('Preserve existing review update outputs')
    hashes = {name: cpu.digest(REPO / 'src/agent_rf' / name) for name in OLD}
    replacements = {'__NEW_HASHES__': repr(hashes), '__OLD_HASHES__': repr(OLD),
        '__VERSION__': cpu.VERSION, '__MODEL_NAME__': cpu.MODEL_NAME, '__MANIFEST_SHA__': cpu.MANIFEST_SHA256,
        '__RF_SHA__': cpu.MODEL_SHA256, '__META_SHA__': cpu.METADATA_SHA256, '__RF_MODEL__': cpu.MODEL,
        '__DATA_ROOT__': cpu.DATA_ROOT, '__SPLIT_FP__': cpu.SPLIT_FINGERPRINT, '__CASE_SHA__': cpu.CASE_SHA256,
        '__CPU_KIT__': CPU_KIT, '__CPU_MANIFEST__': CPU_MANIFEST}

    def render(value):
        for old, new in replacements.items():
            value = value.replace(old, new)
        if re.search(r'__[A-Z_]+__', value):
            raise ValueError('Unrendered guest template')
        return value

    update = cpu.UPDATE.replace("('backends.py', 'cli.py')", repr(tuple(OLD)))
    update = update.replace("if instance.cpu_only is not True:", "if instance.cpu_only is not True or instance.requires_external_review is not True:")
    update = update.replace('ollama-cpu-backend-update-', 'live-review-update-')
    if FRESH_EXTRA:
        boundary = '\n"""\nattempted = []'
        if update.count(boundary) != 1:
            raise ValueError('Fresh import probe boundary changed')
        update = update.replace(boundary, '\n' + FRESH_EXTRA.rstrip() + boundary)

    runner = cpu.AGENT
    start = runner.index('    $Session = Get-Content')
    end = runner.index("    $Project =", start)
    runner = runner[:start] + SESSION + runner[end:]
    runner = runner.replace("(Join-Path $PSScriptRoot 'config\\agent.ollama.cpu.example.json')", "(Join-Path $CpuKit 'config\\agent.ollama.cpu.example.json')")
    runner = runner.replace('agent-ollama-cpu-dev-', RUN_PREFIX)
    runner = runner.replace("'status':'dev_in_sample_live_ollama_run'", "'status':" + repr(SUMMARY_STATUS))
    runner = runner.replace("'claims':report['claims'], 'errors':report['errors'],", "'claims':report['claims'], 'errors':report['errors'],\n    'review_policy':report['review_policy'], 'claims_semantic_validation':'not_performed',\n    'external_tool_successes':[entry['tool'] for entry in report['observations'] if entry['source']=='agent' and entry['tool'] in {'inspect_packing','extract_strings','inspect_capabilities','test_yara'} and entry['status']=='ok'],")
    runner = runner.replace("'review_policy':report['review_policy'],", "'review_policy':report['review_policy'], 'tool_availability':report.get('tool_availability'),\n    'rejected_claims':report.get('rejected_claims', []),")
    runner = runner.replace("if report['status'] != 'completed': raise SystemExit(1)", "if report['status'] != 'completed' or not report['review_policy']['satisfied']: raise SystemExit(1)")
    runner = runner.replace('LIVE CPU AGENT DEV RUN RECORDED', SUCCESS_LINE)
    if RUNNER_TRANSFORM is not None:
        runner = RUNNER_TRANSFORM(runner)
    files = {'KIT_COMMON.ps1': cpu.COMMON.encode('utf-8-sig'),
        STAGES[0]: render(update).encode('utf-8-sig'), STAGES[1]: render(runner).encode('utf-8-sig')}
    for name in OLD:
        raw = (REPO / 'src/agent_rf' / name).read_bytes()
        compile(raw, name, 'exec')
        files['payload/' + name] = raw
    for name, source in EXTRA_FILES.items():
        if name in files or not name or '..' in Path(name).parts or '\\' in name or ':' in name or name.startswith('/'):
            raise ValueError('Invalid extra payload name')
        files[name] = Path(source).read_bytes()
    records = {name: {'size': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()} for name, raw in files.items()}
    manifest = {'schema':'agentrf_live_review_update_v1', 'module_hashes':hashes,
                'old_module_hashes':OLD, 'files':[{'path':name, **record} for name, record in sorted(records.items())]}
    raw = (json.dumps(manifest, indent=2, sort_keys=True) + '\n').encode()
    manifest_hash = hashlib.sha256(raw).hexdigest()
    files['FILE_MANIFEST.json'] = raw
    records['FILE_MANIFEST.json'] = {'size':len(raw), 'sha256':manifest_hash}
    # Build no executable and open no dataset. The launcher pins every small member.
    with zipfile.ZipFile(targets[0], 'x', compression=zipfile.ZIP_DEFLATED) as z:
        for name, raw in files.items():
            z.writestr(name, raw)
    package_hash = cpu.digest(targets[0])
    extraction = cpu.EXTRACT.replace('__EXPECTED_FILES__', repr(records)).replace('__ZIP_HASH__', package_hash)
    launcher = r'''& {
    $ErrorActionPreference = 'Stop'
    Import-Module Microsoft.PowerShell.Utility -Scope Local
    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $Python = 'C:\Lab\AgentRF\agent_rf\.venv\Scripts\python.exe'
    $Archive = 'C:\Lab\AgentRF\__PACKAGE__'
    if ((Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash.ToLowerInvariant() -ne '__ZIP_HASH__') { throw 'Review update ZIP checksum differs.' }
    $Stage = Join-Path 'C:\Lab\AgentRF' ('live-review-kit-' + [guid]::NewGuid().ToString('N'))
    $Code = @'
__EXTRACT__
'@
    $Code | & $Python -B -u - $Archive $Stage
    if ($LASTEXITCODE -ne 0) { throw 'Review update extraction failed.' }
    $Shell = if ([Environment]::Is64BitProcess) { Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe' } else { Join-Path $env:WINDIR 'Sysnative\WindowsPowerShell\v1.0\powershell.exe' }
    foreach ($Name in @(__STAGES__)) {
        Write-Host ('RUNNING: ' + $Name)
        & $Shell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Stage $Name) -ManifestHash '__MANIFEST_HASH__'
        if ($LASTEXITCODE -ne 0) { throw ('Stopped at ' + $Name + '; preserve console/reports.') }
    }
}
'''.replace('__PACKAGE__', PACKAGE).replace('__ZIP_HASH__', package_hash).replace('__EXTRACT__', extraction.rstrip()).replace('__STAGES__', ', '.join(repr(n) for n in STAGES)).replace('__MANIFEST_HASH__', manifest_hash)
    targets[1].write_text(launcher, encoding='utf-8-sig')
    return {'package':str(targets[0]), 'bytes':targets[0].stat().st_size, 'sha256':package_hash,
            'launcher':str(targets[1]), 'launcher_sha256':cpu.digest(targets[1]),
            'manifest_sha256':manifest_hash, 'module_hashes':hashes}


if __name__ == '__main__':
    print(json.dumps(build(REPO.parent / 'outputs'), indent=2))
