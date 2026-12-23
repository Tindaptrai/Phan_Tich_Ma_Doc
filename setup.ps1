# AgentRF for a clean Windows x64 analysis VM. No global install or admin rights required.
[CmdletBinding()]
param(
    [string]$Wheelhouse,
    [switch]$Agent,
    [switch]$Demo
)
$ErrorActionPreference = 'Stop'
if ($Demo -and $Agent) { throw 'Use -Demo on its own, or install the EMBER model.' }
if (-not $Wheelhouse -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'wheelhouse'))) { $Wheelhouse = Join-Path $PSScriptRoot 'wheelhouse' }
if ($Wheelhouse) { $Wheelhouse = (Resolve-Path -LiteralPath $Wheelhouse).Path }
$Python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
function Invoke-AgentPython {
    & $Python -I -B -X utf8 @args
    if ($LASTEXITCODE -ne 0) { throw "Python failed: $($args[0]). Read the message above." }
}
Push-Location -LiteralPath $PSScriptRoot
try {
    if (-not (Test-Path -LiteralPath $Python -PathType Leaf)) {
        if (-not (Get-Command py.exe -ErrorAction SilentlyContinue)) {
            throw 'Install Python 3.12 x64 with Tk and the Windows Python Launcher (py.exe).'
        }
        & py.exe -3.12 -I -m venv .venv
        if ($LASTEXITCODE -ne 0) { throw 'Cannot create the Python 3.12 virtual environment.' }
    }
    Invoke-AgentPython -c "import sys, tkinter; sys.exit(0 if sys.version_info[:2]==(3,12) and sys.maxsize>2**32 else 'Use Python 3.12 x64 with Tk')"
    $PipArgs = @('--disable-pip-version-check', '--only-binary=:all:','--no-compile')
    if ($Wheelhouse) { $PipArgs += @('--no-index','--find-links',$Wheelhouse) }
    Invoke-AgentPython -m pip install @PipArgs -r requirements.lock 'setuptools==84.2.1' 'wheel==0.48.0'
    Invoke-AgentPython -m pip install --no-index --no-deps --no-build-isolation --disable-pip-version-check --no-compile .
    Invoke-AgentPython -m pip check
    $Check = @('scripts\ember_desktop.py','--check')
    if ($Agent) { $Check += '--agent' }
    Invoke-AgentPython @Check
    if ($Agent -and (Test-Path -LiteralPath 'C:\Lab\AgentRF\ollama-cpu-kit-9af854af141e4f028cb54e658e4142d7')) {
        Invoke-AgentPython scripts\ember_desktop.py --check-agent
        return
    }
    if ($Agent) {
        $Store = Join-Path $env:USERPROFILE 'AgentRF_Offline'
        $Cpu = Join-Path $Store 'ollama_v0.40.17\cpu_runtime\ollama.exe'
        $App = Join-Path $env:LOCALAPPDATA 'Programs\Ollama\ollama.exe'
        $GlobalApp = Join-Path $env:ProgramFiles 'Ollama\ollama.exe'
        if (-not ((Test-Path -LiteralPath $Cpu) -or (Test-Path -LiteralPath $App) -or (Test-Path -LiteralPath $GlobalApp))) {
            Invoke-AgentPython scripts\prepare_ollama_cpu_runtime.py
        }
        $Rel = 'manifests\registry.ollama.ai\library\qwen2.5\3b-instruct'
        $Roots = @((Join-Path $Store 'qwen25_3b_instruct\models'),$env:OLLAMA_MODELS,(Join-Path $env:USERPROFILE '.ollama\models'))
        $Present = $false
        foreach ($Folder in $Roots) {
            if ($Folder -and (Test-Path -LiteralPath (Join-Path $Folder $Rel) -PathType Leaf)) {
                $Present = $true
                break
            }
        }
        if (-not $Present) { Invoke-AgentPython scripts\download_ollama_model_offline.py }
        Invoke-AgentPython scripts\ember_desktop.py --check-agent
        Write-Host 'Agent tools and local Ollama CPU verified.' -ForegroundColor Green
    }
    Write-Host 'RF ready. Start the desktop with run.bat.' -ForegroundColor Green
} finally {
    Pop-Location
}
