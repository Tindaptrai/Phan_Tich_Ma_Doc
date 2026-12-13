"""Build the audited offline guest update and report-only import experiment kit."""

import hashlib
import json
import zipfile
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
OUTPUT = REPO.parent / "outputs"
PACKAGE = "AgentRF_sua_parser_thu_import_20261122.zip"
OLD_TOOLS_SHA256 = "426297fce4ef541fbb813fbcb73a722f0f547d1cbbeff30b236f81a4cd013baa"

UPDATE = r'''& {
    $ErrorActionPreference = 'Stop'
    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $Project = 'C:\Lab\AgentRF\agent_rf'
    $Runs = 'C:\Lab\AgentRF\runs'
    $Python = Join-Path $Project '.venv\Scripts\python.exe'
    $Payload = Join-Path $PSScriptRoot 'payload\tools.py'
    Set-Location -LiteralPath $Project
    $Code = @'
import hashlib
import importlib.util
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

project, runs, payload = (Path(value).resolve(strict=True) for value in sys.argv[1:])
target = project / 'src' / 'agent_rf' / 'tools.py'
resolved = target.resolve(strict=True)
if resolved != target or not resolved.is_relative_to(project):
    raise ValueError('Refusing a redirected module path outside the selected project')
spec = importlib.util.find_spec('agent_rf.tools')
if spec is None or Path(spec.origin).resolve(strict=True) != target:
    raise ValueError('The selected venv does not import tools.py from this editable project')
old_hash = '__OLD_HASH__'
new_hash = '__NEW_HASH__'
candidate = payload.read_bytes()
if hashlib.sha256(candidate).hexdigest() != new_hash:
    raise ValueError('Updated tools.py payload checksum differs')
compile(candidate, str(target), 'exec')
original = target.read_bytes()
actual = hashlib.sha256(original).hexdigest()
if actual not in {old_hash, new_hash}:
    raise ValueError('tools.py contains an unrecognized local edit; preserved without overwrite')

# Exercise the candidate before replacement, using only a harmless Python child.
candidate_spec = importlib.util.spec_from_file_location('agent_rf._vm_tools_candidate', payload)
module = importlib.util.module_from_spec(candidate_spec)
candidate_spec.loader.exec_module(module)
result = module.run_static_process(
    [sys.executable, '-c', 'import os; os.write(1, b\'{"smoke":true}\'); os.write(2, b"local warning")'],
    timeout=5, max_bytes=256,
)
if result.get('status') != 'ok' or json.loads(result['output']) != {'smoke': True} or result.get('stderr') != 'local warning':
    raise ValueError('Candidate separate-stream smoke check failed')
warning = "[!] Heuristic scan is disabled. Use '--heuristicscan' to enable\r\n"
unknown = {'detects': [{'filetype': 'PE64', 'values': [{'type': 'Unknown', 'name': 'Unknown'}]}]}
if module._die_summary(warning + json.dumps(unknown)) != {
    'packer_hits': 0, 'protector_hits': 0, 'unknown_hits': 1, 'scan_inconclusive': True,
}:
    raise ValueError('Candidate DIE Unknown check failed')

backup = None
if actual == old_hash:
    backup = runs / ('tool-parser-fix-' + uuid.uuid4().hex)
    backup.mkdir(exist_ok=False)
    with (backup / 'tools.py.before').open('xb') as stream:
        stream.write(original)
    record = {'project': str(project), 'target': str(target), 'payload': str(payload),
              'before_sha256': actual, 'after_sha256': new_hash,
              'updated_at_utc': datetime.now(timezone.utc).isoformat(),
              'scope': 'Static analyzer stream capture and DIE summary only', 'status': 'prepared'}
    log = backup / 'update.json'
    log.write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8')
    temporary = target.with_name('.tools-update-' + uuid.uuid4().hex + '.tmp')
    try:
        with temporary.open('xb') as stream:
            stream.write(candidate)
            stream.flush()
            os.fsync(stream.fileno())
        if target.resolve(strict=True) != resolved or hashlib.sha256(target.read_bytes()).hexdigest() != actual:
            raise ValueError('tools.py changed while preparing the update')
        os.replace(temporary, target)
    finally:
        if temporary.exists():
            temporary.unlink()
    if hashlib.sha256(target.read_bytes()).hexdigest() != new_hash:
        raise ValueError('Installed tools.py checksum differs; original retained in backup')
    record['status'] = 'applied'
    log.write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8')
print(json.dumps({'module_update': 'applied' if actual == old_hash else 'already_current',
                  'module': str(target), 'sha256': new_hash,
                  'backup': str(backup) if backup else None, 'candidate_smoke': 'passed'}, indent=2))
'@
    $Code | & $Python - $Project $Runs $Payload
    if ($LASTEXITCODE -ne 0) { throw 'Parser update failed. Inspect the error above.' }
    & $Python -c "import hashlib,pathlib,sys; import agent_rf.tools as t; p=pathlib.Path(t.__file__); assert hashlib.sha256(p.read_bytes()).hexdigest()==sys.argv[1]; print('FRESH IMPORT OK: '+str(p))" '__NEW_HASH__'
    if ($LASTEXITCODE -ne 0) { throw 'Fresh Python import check failed. Original module is in the backup.' }
}
'''

IMPORT_HEADER = r'''& {
    $ErrorActionPreference = 'Stop'
    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    Set-Location -LiteralPath 'C:\Lab\AgentRF\agent_rf'
    $Python = (Resolve-Path -LiteralPath '.\.venv\Scripts\python.exe').Path
    $Features = 'C:\Lab\AgentRF\runs\dev-features-f1703ce63ca244209df6709613ed81e6\dev_features.csv'
    $Dataset = 'C:\Lab\AgentRF\datasets\reviewed-2618e2f8fee342dcb2a8d4f6b34b5ec4\dataset'
    $Split = Join-Path $Dataset 'e2_split.csv'
    $Baseline = 'C:\Lab\AgentRF\runs\rf-baseline-021916cece254766b8931bcdf1601463'
    $Output = Join-Path 'C:\Lab\AgentRF\runs' ('rf-dev-imports-' + [guid]::NewGuid().ToString('N'))
    $Code = @'
'''

IMPORT_FOOTER = r'''
# Keep progress visible in Windows PowerShell 5.1 without stderr error records.
sys.stderr = sys.stdout
result = run_import_experiment(*sys.argv[1:])
brief = {key: result[key] for key in (
    'output', 'status', 'domain', 'dev_rows', 'baseline_reproduced',
    'baseline_metrics', 'nested_metrics', 'metric_delta', 'promising_gate', 'warnings',
)}
brief['full_dev_selection'] = {key: result['full_dev_selection'][key]
                               for key in ('representation', 'metrics', 'interpretation')}
brief['outer_choices'] = [{key: row[key] for key in ('outer_fold', 'representation')}
                          for row in result['outer_selections']]
print(json.dumps(brief, indent=2))
'@
    $Code | & $Python -u - $Features $Split $Baseline $Dataset $Output
    if ($LASTEXITCODE -ne 0) { throw 'Import experiment failed. Inspect the error above.' }
    Write-Host "`nRF IMPORT EXPERIMENT READY: $Output"
}
'''

README = '''GOI SUA DOC DIE/FLOSS VA THU DAC TRUNG IMPORT - 22/11/2026

1. SUA_DIE_FLOSS.ps1: kiem checksum module cu, smoke test, backup, cap nhat
   duy nhat src/agent_rf/tools.py. Ho tro chay lai neu da dung ban moi.
   Neu tools.py da bi sua rieng thi dung va giu nguyen file.
2. DOI_CHIEU_2_MAU_DEV.ps1: chay lai DIE/capa/FLOSS tren 2 mau DEV da chon.
   Moi tool co gioi han 120 giay va tong stdout+stderr 1 MiB.
   stderr duoc luu trong JSON va file .stderr.txt, khong dua vao prompt.
   DIE Unknown la chua ket luan duoc, khong phai bang chung khong dong goi.
3. THU_DAC_TRUNG_IMPORT_RF.ps1: baseline 21 cot so voi 21 cot + hien dien
   API/DLL, van RF 200 cay, seed 198, nguong 0.5. Toi da 64 token,
   min_df=2, bo token hang; tu dien chi hoc tren training cua tung fold.
   Chay nested DEV CV, tao bao cao moi, khong ghi/deploy model.

Chi doc mau DEV trong FLARE VM; khong thuc thi mau EXE. 95 file TEST chua mo.
Khong doi nhan, split, RF baseline hay cai them thu vien. Kit dung venv hien co.
Nested CV nay van mang tinh tham do vi thiet ke feature sau khi xem loi DEV.
Khong coi metric DEV la kha nang phat hien ma doc ngoai lab.

Nguon host: AgentRF. Kiem thu: 213 passed, 116.19s
truoc dong goi; kiem tra rieng launcher/update/wrapper duoc ghi trong tai lieu.
Phan thu 8 config truoc do khong cai thien; giu RF baseline F1=75.86%.
Dung khoi lenh CHAY_GOI_SUA_PARSER_THU_IMPORT.txt duoc giao rieng ngoai ZIP;
khoi nay kiem checksum ZIP truoc khi giai nen. CHAY_GOI.txt chi la ban tham khao.
'''


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def build():
    tools = (REPO / "src/agent_rf/tools.py").read_bytes()
    new_hash = sha(tools)
    update = UPDATE.replace("__OLD_HASH__", OLD_TOOLS_SHA256).replace("__NEW_HASH__", new_hash)
    experiment = (REPO / "scripts/experiment_rf_imports.py").read_text(encoding="utf-8")
    experiment = experiment.split('\nif __name__ == "__main__":', 1)[0]
    pair = (OUTPUT / "DOI_CHIEU_2_MAU_DEV.ps1").read_text(encoding="utf-8-sig")
    marker = "        statuses[name] = result['status']"
    pair = pair.replace(marker, "        if isinstance(result.get('stderr'), str):\n"
                        "            (directory / (name + '.stderr.txt')).write_text(result['stderr'], encoding='utf-8')\n" + marker)
    if ".stderr.txt" not in pair:
        raise ValueError("Could not add separate local stderr retention to the pair wrapper")
    scripts = ["SUA_DIE_FLOSS.ps1", "DOI_CHIEU_2_MAU_DEV.ps1", "THU_DAC_TRUNG_IMPORT_RF.ps1"]
    files = {
        "payload/tools.py": tools,
        scripts[0]: update.encode("utf-8-sig"),
        scripts[1]: pair.encode("utf-8-sig"),
        scripts[2]: (IMPORT_HEADER + experiment + IMPORT_FOOTER).encode("utf-8-sig"),
        "DOC_TRUOC.txt": README.encode("utf-8"),
    }
    script_hashes = {name: sha(files[name]) for name in scripts}
    rows = ",\n".join(f"        @('{name}', '{digest}')" for name, digest in script_hashes.items())
    # The ZIP itself is verified by the separately delivered launcher. This inner
    # launcher also verifies every script before starting the first mutation.
    inner = r'''& {
    $ErrorActionPreference = 'Stop'
    Import-Module Microsoft.PowerShell.Utility -Scope Local
    $Python = 'C:\Lab\AgentRF\agent_rf\.venv\Scripts\python.exe'
    $Archive = 'C:\Lab\AgentRF\__PACKAGE__'
    $Stage = Join-Path 'C:\Lab\AgentRF' ('parser-import-kit-' + [guid]::NewGuid().ToString('N'))
    if (-not (Test-Path -LiteralPath $Archive -PathType Leaf)) { throw 'Copy the kit ZIP to C:\Lab\AgentRF first.' }
__VERIFY_ZIP__
    & $Python -c "import pathlib,sys,zipfile; p=pathlib.Path(sys.argv[2]); p.mkdir(exist_ok=False); z=zipfile.ZipFile(sys.argv[1]); assert z.testzip() is None; z.extractall(p)" $Archive $Stage
    if ($LASTEXITCODE -ne 0) { throw 'ZIP extraction failed.' }
    $Scripts = @(
__ROWS__
    )
    foreach ($Item in $Scripts) {
        $File = Join-Path $Stage $Item[0]
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $File).Hash.ToLowerInvariant() -ne $Item[1]) { throw ('Script checksum differs: ' + $Item[0]) }
    }
    $Shell = if ([Environment]::Is64BitProcess) {
        Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    } else {
        Join-Path $env:WINDIR 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    }
    foreach ($Item in $Scripts) {
        Write-Host ('RUNNING: ' + $Item[0])
        & $Shell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Stage $Item[0])
        if ($LASTEXITCODE -ne 0) { throw ('Stopped at: ' + $Item[0]) }
    }
}
'''.replace("__PACKAGE__", PACKAGE).replace("__ROWS__", rows)
    files["CHAY_GOI.txt"] = inner.replace("__VERIFY_ZIP__", "    # The separately delivered launcher verifies the ZIP checksum first.").encode("utf-8-sig")
    files["SHA256SUMS.txt"] = ("\n".join(f"{sha(raw)}  {name}" for name, raw in files.items()) + "\n").encode("ascii")
    package = OUTPUT / PACKAGE
    if package.exists():
        raise FileExistsError(f"Preserve any published kit: {package}")
    with zipfile.ZipFile(package, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, raw in files.items():
            info = zipfile.ZipInfo(name, date_time=(2026, 11, 22, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, raw)
    package_hash = sha(package.read_bytes())
    verification = "    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $Archive).Hash.ToLowerInvariant() -ne '" + package_hash + "') { throw 'ZIP checksum differs.' }"
    launcher = OUTPUT / "CHAY_GOI_SUA_PARSER_THU_IMPORT.txt"
    launcher.write_text(inner.replace("__VERIFY_ZIP__", verification), encoding="utf-8-sig")
    (OUTPUT / PACKAGE.replace(".zip", "_SHA256.txt")).write_text(f"{package_hash}  {PACKAGE}\n", encoding="ascii")
    print(json.dumps({"package": str(package), "bytes": package.stat().st_size,
                      "sha256": package_hash, "launcher": str(launcher), "scripts": script_hashes,
                      "old_tools_sha256": OLD_TOOLS_SHA256, "new_tools_sha256": new_hash}, indent=2))


if __name__ == "__main__":
    build()
