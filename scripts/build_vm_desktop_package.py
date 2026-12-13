"""Package a sibling desktop app without changing the frozen agent_rf engine."""

import hashlib
import importlib.util
import json
import zipfile
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
PACKAGE = 'AgentRF_Desktop_v2_0.zip'
LAUNCHER = 'CAP_NHAT_AGENT_RF_V2_0.txt'
INSTALLER = 'AgentRF_v2_0_FLARE_VM.zip'
PREPARE_ENDPOINT = 'http://127.0.0.1:11435'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def cpu_helper():
    spec = importlib.util.spec_from_file_location('old_cpu_review_builder', REPO / 'scripts/build_vm_live_review_package.py')
    old = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(old)
    helper = (REPO / 'scripts/prepare_desktop_ollama_cpu.ps1').read_text(encoding='utf-8')
    substitutions = {
        '__CPU_KIT__': old.CPU_KIT,
        '__CPU_MANIFEST__': old.CPU_MANIFEST,
        '__VERSION__': old.cpu.VERSION,
        '__MODEL_NAME__': old.cpu.MODEL_NAME,
        '__MODEL_DIGEST__': old.cpu.MANIFEST_SHA256,
        '__ENDPOINT__': PREPARE_ENDPOINT,
    }
    for placeholder, value in substitutions.items():
        helper = helper.replace(placeholder, value)
    return helper.encode('utf-8-sig')

VERIFY = r'''    $ErrorActionPreference = 'Stop'
    Import-Module Microsoft.PowerShell.Utility -Scope Local
    $OutputEncoding = [Text.UTF8Encoding]::new($false)
    $ManifestPath = Join-Path $PSScriptRoot 'FILE_MANIFEST.json'
    if ((Get-FileHash -LiteralPath $ManifestPath -Algorithm SHA256).Hash.ToLowerInvariant() -ne $ManifestHash) { throw 'Desktop manifest changed.' }
    $Manifest = Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($Item in $Manifest.files) {
        if ($Item.path -match '(^|/)\.\.(/|$)|[:\\]' -or $Item.path.StartsWith('/')) { throw 'Unsafe desktop package member.' }
        $Path = Join-Path $PSScriptRoot $Item.path
        $Info = Get-Item -LiteralPath $Path -Force
        if ($Info.PSIsContainer -or ($Info.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $Info.Length -ne $Item.size) { throw ('Desktop member type/size changed: ' + $Item.path) }
        if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $Item.sha256) { throw ('Desktop member checksum changed: ' + $Item.path) }
    }
    $Project = 'C:\Lab\AgentRF\agent_rf'
    $Python = Join-Path $Project '.venv\Scripts\python.exe'
    Set-Location -LiteralPath $Project
'''


RUN = r'''param([Parameter(Mandatory)][string]$ManifestHash, [switch]$CheckOnly, [switch]$ElevatedRetry)
& {
__VERIFY__
    if (-not $CheckOnly) {
        $Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $Principal = New-Object Security.Principal.WindowsPrincipal($Identity)
        $IsAdministrator = $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if (-not $IsAdministrator) {
            if ($ElevatedRetry) { throw 'Administrator elevation did not complete; no app was started.' }
            $ElevationShell = if ([Environment]::Is64BitProcess) { Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe' } else { Join-Path $env:WINDIR 'Sysnative\WindowsPowerShell\v1.0\powershell.exe' }
            $ElevationArguments = @('-NoProfile', '-WindowStyle', 'Hidden', '-ExecutionPolicy', 'Bypass', '-File', ('"' + (Join-Path $PSScriptRoot 'CHAY_AGENT_RF.ps1') + '"'), '-ManifestHash', $ManifestHash, '-ElevatedRetry')
            try {
                $ElevatedProcess = Start-Process -FilePath $ElevationShell -ArgumentList $ElevationArguments -Verb RunAs -WindowStyle Hidden -PassThru
            } catch { throw 'Administrator launch was canceled or unavailable. Open AgentRF again when ready.' }
            [pscustomobject]@{status='desktop_elevation_requested'; pid=$ElevatedProcess.Id; analysis_started=$false} | ConvertTo-Json
            return
        }
    }
    if ($CheckOnly) {
        $Code = @'
import json, sys, tkinter
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from agent_rf_desktop.service import AppSettings
from agent_rf.candidate_evaluation import _load_release
settings = AppSettings.from_file(Path(sys.argv[2]))
_, record, bundle, _ = _load_release(settings.release_record, settings.release_sha256)
print(json.dumps({'status':'desktop_ready', 'tk_version':tkinter.Tcl().eval('info patchlevel'),
    'model_id':bundle['metadata']['model_id'], 'feature_count':len(bundle['metadata']['feature_names']),
    'release_status':record['status'], 'source_files_opened':0, 'engine_modified':False}, indent=2))
'@
        $Code | & $Python -B -u - (Join-Path $PSScriptRoot 'app') (Join-Path $PSScriptRoot 'app\app_config.json')
        if ($LASTEXITCODE -ne 0) { throw 'Desktop preflight failed. Check Python Tcl/Tk and the frozen release; no samples were analyzed.' }
        return
    }
    $Pythonw = Join-Path $Project '.venv\Scripts\pythonw.exe'
    if (-not (Test-Path -LiteralPath $Pythonw -PathType Leaf)) { $Pythonw = $Python }
    $Id = [guid]::NewGuid().ToString('N')
    $Stdout = Join-Path $PSScriptRoot ('startup-' + $Id + '.stdout.log')
    $Stderr = Join-Path $PSScriptRoot ('startup-' + $Id + '.stderr.log')
    $Arguments = @('-B', ('"' + (Join-Path $PSScriptRoot 'app\launch.py') + '"'), '--config', ('"' + (Join-Path $PSScriptRoot 'app\app_config.json') + '"'))
    $Started = Start-Process -FilePath $Pythonw -ArgumentList $Arguments -WorkingDirectory $Project -WindowStyle Normal -RedirectStandardOutput $Stdout -RedirectStandardError $Stderr -PassThru
    [pscustomobject]@{status='desktop_started'; pid=$Started.Id; stdout_log=$Stdout; stderr_log=$Stderr} | ConvertTo-Json
}
'''


INSTALL = r'''param([Parameter(Mandatory)][string]$ManifestHash, [switch]$NoShortcut, [switch]$NoLaunch)
& {
__VERIFY__
    & (Join-Path $PSScriptRoot 'CHAY_AGENT_RF.ps1') -ManifestHash $ManifestHash -CheckOnly
    $ShortcutPath = $null
    if (-not $NoShortcut) {
        $Desktop = [Environment]::GetFolderPath('Desktop')
        $ShortcutPath = Join-Path $Desktop 'AgentRF - Phan tich EXE v2.0.lnk'
        if (Test-Path -LiteralPath $ShortcutPath) { $ShortcutPath = Join-Path $Desktop ('AgentRF - Phan tich EXE v2.0-' + [guid]::NewGuid().ToString('N').Substring(0,8) + '.lnk') }
        $ShellPath = if ([Environment]::Is64BitProcess) { Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe' } else { Join-Path $env:WINDIR 'Sysnative\WindowsPowerShell\v1.0\powershell.exe' }
        $Wsh = New-Object -ComObject WScript.Shell
        $Link = $Wsh.CreateShortcut($ShortcutPath)
        $Link.TargetPath = $ShellPath
        $Link.Arguments = '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + (Join-Path $PSScriptRoot 'CHAY_AGENT_RF.ps1') + '" -ManifestHash ' + $ManifestHash
        $Link.WorkingDirectory = $Project
        $Link.Description = 'AgentRF - Phan tich tinh mot tep EXE'
        $Link.Save()
    }
    [pscustomobject]@{status='desktop_installed'; application_directory=$PSScriptRoot; shortcut=$ShortcutPath; engine_modified=$false; test_replayed=$false} | ConvertTo-Json
    if (-not $NoLaunch) { & (Join-Path $PSScriptRoot 'CHAY_AGENT_RF.ps1') -ManifestHash $ManifestHash }
}
'''


def _bundle_installer(destination, archive, launch_block):
    """One transfer into the existing course VM. Keep the verified app ZIP intact."""
    old = "    $Archive = 'C:\\Lab\\AgentRF\\" + PACKAGE + "'"
    assert old in launch_block
    script = launch_block.replace(old, "    $Archive = Join-Path $PSScriptRoot '" + PACKAGE + "'")
    script = script.encode("utf-8-sig")
    cmd = r'''@echo off
setlocal DisableDelayedExpansion
set "AGENTRF_SETUP=%~dp0goi\install.ps1"
set "SHELLPS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%AGENTRF_SETUP%" (
    echo Extract the entire AgentRF ZIP first.
    pause
    exit /b 1
)
"%SHELLPS%" -NoProfile -NonInteractive -Command "Import-Module Microsoft.PowerShell.Utility; if ((Get-FileHash -LiteralPath $env:AGENTRF_SETUP -Algorithm SHA256).Hash -ne '__SCRIPT_SHA__') { exit 1 }"
if errorlevel 1 (
    echo Could not verify the installation script.
    pause
    exit /b 1
)
"%SHELLPS%" -NoProfile -ExecutionPolicy Bypass -File "%AGENTRF_SETUP%"
if errorlevel 1 (
    echo Setup did not finish. Check the error above.
    pause
    exit /b 1
)
exit /b 0
'''.replace('__SCRIPT_SHA__', sha(script)).replace('\n', '\r\n').encode('ascii')
    note = """AgentRF v2.0 cho FLARE VM đã có bộ v1.8 hoặc v1.9

1. Đóng cửa sổ AgentRF cũ và giải nén toàn bộ gói vào một thư mục mới trong VM.
2. Nhấp chuột phải vào CAI_DAT.cmd và chọn Run as administrator một lần.
3. Từ lần sau mở shortcut AgentRF - Phan tich EXE v2.0 trên Desktop.

Ứng dụng tự kiểm tra phiên Ollama khi mở. Khi chọn Agent + công cụ, ứng dụng
xác minh lại tiến trình, cổng và mô hình trước khi gửi yêu cầu. RF nhanh
hoạt động độc lập. Nếu cần quay lại bản cũ, shortcut cũ vẫn được giữ.
Trong chế độ Agent + công cụ, mở Nhận định Agent để đọc kết luận tiếng Việt.
Chọn Xem JSON gốc để đối chiếu các phát hiện. Nút Xuất báo cáo lưu cả bản
tiếng Việt trong desktop_report.md và dữ liệu trong desktop_report.json.
Không cần kết nối Internet, chạy script khôi phục riêng hay huấn luyện lại RF.
"""
    with zipfile.ZipFile(destination, 'x', compression=zipfile.ZIP_DEFLATED) as outer:
        outer.writestr('CAI_DAT.cmd', cmd)
        outer.writestr('HUONG_DAN.txt', note.encode('utf-8-sig'))
        outer.writestr('goi/install.ps1', script)
        outer.write(archive, 'goi/' + PACKAGE, compress_type=zipfile.ZIP_STORED)


def build(output_dir):
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    archive, launcher = output / PACKAGE, output / LAUNCHER
    installer = output / INSTALLER
    if archive.exists() or launcher.exists() or installer.exists():
        raise FileExistsError('Preserve published desktop package')
    helper = cpu_helper()
    config = json.loads((REPO / 'desktop_app/app_config.example.json').read_text())
    config.update(prepare_script='../helpers/PREPARE_OLLAMA_CPU.ps1', prepare_sha256=sha(helper),
                  prepare_endpoint="portable-loopback")
    files = {'CHAY_AGENT_RF.ps1': RUN.replace('__VERIFY__', VERIFY.rstrip()).encode('utf-8-sig'),
             'CAI_DAT_AGENT_RF.ps1': INSTALL.replace('__VERIFY__', VERIFY.rstrip()).encode('utf-8-sig'),
             'helpers/PREPARE_OLLAMA_CPU.ps1': helper,
             'app/app_config.json': (json.dumps(config, indent=2) + '\n').encode(),
             'README.md': (REPO / 'docs/DESKTOP_APP.md').read_bytes()}
    for name in ('launch.py', 'agent_rf_desktop/__init__.py', 'agent_rf_desktop/service.py', 'agent_rf_desktop/gui.py',
                 'agent_rf_desktop/grounded_backend.py', 'agent_rf_desktop/assessment.py',
                 'agent_rf_desktop/threat_evidence.py', 'agent_rf_desktop/capa_evidence.py',
                 'agent_rf_desktop/evidence_v2.py', 'agent_rf_desktop/agent_report.py',
                 'agent_rf_desktop/rf_explanation.py'):
        raw = (REPO / 'desktop_app' / name).read_bytes()
        if name == "launch.py":
            assert raw.count(b"__PACKAGED_HELPER_PIN__") == 1
            raw = raw.replace(b"__PACKAGED_HELPER_PIN__", sha(helper).encode("ascii"))
        compile(raw, name, 'exec')
        files['app/' + name] = raw
    records = {name: {'size': len(raw), 'sha256': sha(raw)} for name, raw in files.items()}
    manifest = {'schema':'agent_rf_desktop_package_v1', 'files':[{'path':name, **item} for name,item in sorted(records.items())]}
    raw = (json.dumps(manifest, indent=2, sort_keys=True) + '\n').encode()
    files['FILE_MANIFEST.json'] = raw
    manifest_hash = sha(raw)
    records['FILE_MANIFEST.json'] = {'size':len(raw), 'sha256':manifest_hash}
    with zipfile.ZipFile(archive, 'x', compression=zipfile.ZIP_DEFLATED) as zipped:
        for name, raw in files.items(): zipped.writestr(name, raw)
    archive_hash = sha(archive.read_bytes())
    spec = importlib.util.spec_from_file_location('release_builder_extract', REPO / 'scripts/build_vm_candidate_release_package.py')
    release = importlib.util.module_from_spec(spec); spec.loader.exec_module(release)
    extract = release.EXTRACT.replace('__EXPECTED__', repr(records)).replace('__ZIP_SHA__', archive_hash)
    block = r'''& {
    $ErrorActionPreference = 'Stop'
    Import-Module Microsoft.PowerShell.Utility -Scope Local
    $OutputEncoding = [Text.UTF8Encoding]::new($false)
    $Python = 'C:\Lab\AgentRF\agent_rf\.venv\Scripts\python.exe'
    $InstallIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $InstallPrincipal = New-Object Security.Principal.WindowsPrincipal($InstallIdentity)
    if (-not $InstallPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Open PowerShell as Administrator in FLARE VM before installing AgentRF.' }
    $Archive = 'C:\Lab\AgentRF\__PACKAGE__'
    if ((Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash.ToLowerInvariant() -ne '__ZIP_SHA__') { throw 'Desktop ZIP checksum differs.' }
    $Kit = Join-Path 'C:\Lab\AgentRF' ('desktop-app-' + [guid]::NewGuid().ToString('N'))
    $Code = @'
__EXTRACT__
'@
    $Code | & $Python -I -B -u - $Archive $Kit
    if ($LASTEXITCODE -ne 0) { throw 'Desktop extraction failed.' }
    $Shell = if ([Environment]::Is64BitProcess) { Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe' } else { Join-Path $env:WINDIR 'Sysnative\WindowsPowerShell\v1.0\powershell.exe' }
    & $Shell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Kit 'CAI_DAT_AGENT_RF.ps1') -ManifestHash '__MANIFEST_SHA__'
    if ($LASTEXITCODE -ne 0) { throw 'Desktop installation needs review. Preserve console and startup logs.' }
}
'''.replace('__PACKAGE__', PACKAGE).replace('__ZIP_SHA__', archive_hash).replace('__EXTRACT__', extract.rstrip()).replace('__MANIFEST_SHA__', manifest_hash)
    launcher.write_text(block, encoding='utf-8-sig')
    _bundle_installer(installer, archive, block)
    return {'package':str(archive), 'bytes':archive.stat().st_size, 'sha256':archive_hash,
            'installer':str(installer), 'installer_sha256':sha(installer.read_bytes()),
            'manifest_sha256':manifest_hash, 'launcher':str(launcher), 'launcher_sha256':sha(launcher.read_bytes()),
            'helper_sha256':sha(helper), 'member_count':len(files)}


if __name__ == '__main__':
    print(json.dumps(build(REPO.parent / 'outputs'), indent=2))
