"""Package a separate RF import candidate fit for the existing offline guest."""

import hashlib
import json
import zipfile
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
OUTPUT = REPO.parent / "outputs"
PACKAGE = "AgentRF_rf_import_candidate_20261122.zip"

FIT_SCRIPT = r'''& {
    $ErrorActionPreference = 'Stop'
    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    Set-Location -LiteralPath 'C:\Lab\AgentRF\agent_rf'
    $Python = (Resolve-Path -LiteralPath '.\.venv\Scripts\python.exe').Path
    $Script = Join-Path $PSScriptRoot 'payload\fit_rf_import_candidate.py'
    $Features = 'C:\Lab\AgentRF\runs\dev-features-f1703ce63ca244209df6709613ed81e6\dev_features.csv'
    $Dataset = 'C:\Lab\AgentRF\datasets\reviewed-2618e2f8fee342dcb2a8d4f6b34b5ec4\dataset'
    $Split = Join-Path $Dataset 'e2_split.csv'
    $Baseline = 'C:\Lab\AgentRF\runs\rf-baseline-021916cece254766b8931bcdf1601463'
    $ImportRun = 'C:\Lab\AgentRF\runs\rf-dev-imports-a7c66e915d174cc38d8e667b5879dd85'
    $AuditRun = 'C:\Lab\AgentRF\runs\rf-import-audit-2d3f67c4727940d785f036b8e795d28f'
    $Output = Join-Path 'C:\Lab\AgentRF\runs' ('rf-import-candidate-' + [guid]::NewGuid().ToString('N'))
    $Code = @'
import json
import runpy
import sys
sys.stderr = sys.stdout
module = runpy.run_path(sys.argv[1], run_name='_candidate_fit_bootstrap')
result = module['fit_candidate'](*sys.argv[2:])
print(json.dumps(result, indent=2))
'@
    $Code | & $Python -u - $Script $Features $Split $Baseline $Dataset $ImportRun $AuditRun $Output
    if ($LASTEXITCODE -ne 0) { throw 'Import candidate fitting failed. Inspect the error above.' }
    Write-Host "`nRF IMPORT CANDIDATE READY: $Output"
}
'''

NOTES = '''RF IMPORT CANDIDATE - 22/11/2026

Fit mot Random Forest ung vien tren 45 approved DEV, vocabulary hoc mot lan
tren 45 DEV voi min_df2/dropconstants/cap64. Van 200cay, seed198, threshold0.5.
Noi lai audit metadata, hash/remeasure21features va token cua 45DEV truocfit.
Khong mo95test, khong goianalyzer/chaymau, khong cai thu vien hay goiSLM/API.

Artifact ghi vao run moi, baseline giu nguyen. Vocabulary cuoi khong batbuoc
bang35tokenunionouter. Ketqua nestedDEV100% thuoc quytrinh thunghiem truoc,
khong phai phepdanhgia moi cua model fit45. Khong dung trainingaccuracy.

Core Agent hien dung schema21feature. Candidate dung schema rieng co them
importpresence va can predictor tuongthich truoc khi dua vao Agent/freeze/test.
Goi nay tao artifact candidate va kiem roundtrip, chua tichhop Agent live.

GetComputerNameA/GetModuleFileNameA la API Windows hople; suco mat cua chung
trong15duong/0am la daumau lab, khong phai luat ma doc. False buildproxyflags
khong chungminh doclapnguon; score RF khong phai xacsuat ma doc da hieu chinh.

Dung file CHAY_HUAN_LUYEN_RF_IMPORT_CANDIDATE.txt duoc giao rieng ngoaiZIP.
Launcher kiem checksum ZIP va toan bo payload truoc khi chay.
'''


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def build():
    files = {"HUAN_LUYEN_RF_IMPORT_CANDIDATE.ps1": FIT_SCRIPT.encode("utf-8-sig"),
             "DOC_TRUOC.txt": NOTES.encode("utf-8")}
    for name in ("fit_rf_import_candidate.py", "experiment_rf_imports.py", "audit_rf_import_report.py"):
        files["payload/" + name] = (REPO / "scripts" / name).read_bytes()
    checksums = {name: sha(raw) for name, raw in files.items()}
    files["SHA256SUMS.txt"] = ("\n".join(f"{digest}  {name}" for name, digest in checksums.items()) + "\n").encode("ascii")
    package = OUTPUT / PACKAGE
    if package.exists():
        raise FileExistsError(f"Preserve any published kit: {package}")
    with zipfile.ZipFile(package, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, raw in files.items():
            info = zipfile.ZipInfo(name, date_time=(2026, 11, 22, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, raw)
    digest = sha(package.read_bytes())
    rows = ",\n".join(f"        @('{name}', '{value}')" for name, value in checksums.items())
    launcher = r'''& {
    $ErrorActionPreference = 'Stop'
    Import-Module Microsoft.PowerShell.Utility -Scope Local
    $Python = 'C:\Lab\AgentRF\agent_rf\.venv\Scripts\python.exe'
    $Archive = 'C:\Lab\AgentRF\__PACKAGE__'
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $Archive).Hash.ToLowerInvariant() -ne '__HASH__') { throw 'ZIP checksum differs. Copy the original kit again.' }
    $Stage = Join-Path 'C:\Lab\AgentRF' ('fit-import-kit-' + [guid]::NewGuid().ToString('N'))
    & $Python -c "import pathlib,sys,zipfile; p=pathlib.Path(sys.argv[2]); p.mkdir(exist_ok=False); z=zipfile.ZipFile(sys.argv[1]); assert z.testzip() is None; z.extractall(p)" $Archive $Stage
    if ($LASTEXITCODE -ne 0) { throw 'ZIP extraction failed.' }
    $Files = @(
__ROWS__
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
    & $Shell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Stage 'HUAN_LUYEN_RF_IMPORT_CANDIDATE.ps1')
    if ($LASTEXITCODE -ne 0) { throw 'Candidate fit failed. Inspect the error above.' }
}
'''.replace("__PACKAGE__", PACKAGE).replace("__HASH__", digest).replace("__ROWS__", rows)
    command = OUTPUT / "CHAY_HUAN_LUYEN_RF_IMPORT_CANDIDATE.txt"
    command.write_text(launcher, encoding="utf-8-sig")
    (OUTPUT / PACKAGE.replace(".zip", "_SHA256.txt")).write_text(f"{digest}  {PACKAGE}\n", encoding="ascii")
    print(json.dumps({"package": str(package), "bytes": package.stat().st_size, "sha256": digest,
                      "launcher": str(command), "payload_hashes": checksums}, indent=2))


if __name__ == "__main__":
    build()
