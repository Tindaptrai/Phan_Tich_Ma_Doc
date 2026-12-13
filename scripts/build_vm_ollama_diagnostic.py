"""Create one guest-only replay block; do not change the Agent or its validators."""

import importlib.util
import json
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('review_builder', REPO / 'scripts/build_vm_live_review_package.py')
review = importlib.util.module_from_spec(spec)
spec.loader.exec_module(review)
PATCH = r'C:\Lab\AgentRF\live-review-kit-2ad6b961866946e3997d72659cabbc0a'
PATCH_MANIFEST = 'c6e6a4cbf2619b4b96348d8e35400a78f163624091f2402745484517990267b9'
REPORT = r'C:\Lab\AgentRF\runs\agent-tool-inventory-dev-c810a4c93f8d4bcf8436498485be2387\agent\report.json'


def build(output_dir):
    target = Path(output_dir) / 'CHAN_DOAN_PHAN_HOI_OLLAMA.txt'
    if target.exists():
        raise FileExistsError('Preserve the existing diagnostic launcher')
    session = review.SESSION
    for key, value in {'__CPU_KIT__':review.CPU_KIT, '__CPU_MANIFEST__':review.CPU_MANIFEST,
                       '__MANIFEST_SHA__':review.cpu.MANIFEST_SHA256, '__VERSION__':review.cpu.VERSION}.items():
        session = session.replace(key, value)
    diagnostic = (REPO / 'scripts/diagnose_ollama_action.py').read_text(encoding='utf-8-sig')
    compile(diagnostic, 'guest_diagnostic.py', 'exec')
    script = r'''& {
    $ErrorActionPreference = 'Stop'
    Import-Module Microsoft.PowerShell.Utility -Scope Local
    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $Patch = '__PATCH__'
    $Expected = '__PATCH_MANIFEST__'
    $ManifestPath = Join-Path $Patch 'FILE_MANIFEST.json'
    if ((Get-FileHash -LiteralPath $ManifestPath -Algorithm SHA256).Hash.ToLowerInvariant() -ne $Expected) { throw 'Inventory kit manifest changed; preserve it.' }
    $Manifest = Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($Item in $Manifest.files) {
        if ($Item.path -match '(^|/)\.\.(/|$)|[:\\]' -or $Item.path.StartsWith('/')) { throw 'Unsafe inventory kit path.' }
        $Path = Join-Path $Patch $Item.path
        if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $Item.sha256) { throw ('Inventory kit checksum changed: ' + $Item.path) }
    }
    . (Join-Path $Patch 'KIT_COMMON.ps1')
__SESSION__
    $Project = 'C:\Lab\AgentRF\agent_rf'
    $Python = Join-Path $Project '.venv\Scripts\python.exe'
    $SavedReport = '__REPORT__'
    $Output = Join-Path 'C:\Lab\AgentRF\runs' ('ollama-action-diagnostic-' + [guid]::NewGuid().ToString('N'))
    Set-Location -LiteralPath $Project
    $Code = @'
__DIAGNOSTIC__
'@
    $Code | & $Python -B -u - $Project $SavedReport $Output
    if ($LASTEXITCODE -ne 0) { throw ('Diagnostic setup failed. Preserve console and ' + $Output) }
    Write-Host ('OLLAMA ACTION DIAGNOSTIC RECORDED: ' + $Output)
    Write-Host ('One new model replay only; no returned tool was dispatched. Owned server PID: ' + $Session.pid)
}
'''
    for key, value in {'__PATCH__':PATCH, '__PATCH_MANIFEST__':PATCH_MANIFEST,
                       '__SESSION__':session.rstrip(), '__REPORT__':REPORT,
                       '__DIAGNOSTIC__':diagnostic.rstrip()}.items():
        script = script.replace(key, value)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(script, encoding='utf-8-sig')
    return {'launcher':str(target), 'bytes':target.stat().st_size, 'sha256':review.cpu.digest(target),
            'kind':'one_new_diagnostic_replay_no_core_update'}


if __name__ == '__main__':
    print(json.dumps(build(REPO.parent / 'outputs'), indent=2))
