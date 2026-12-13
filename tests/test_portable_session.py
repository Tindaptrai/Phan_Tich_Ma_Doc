"""Portable Ollama pointer housekeeping under Windows PowerShell 5.1 with isolated boundaries."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import uuid

import pytest

PS = Path(os.environ.get("WINDIR", "C:/Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
SOURCE = Path(__file__).parents[1] / "scripts/prepare_portable_ollama.ps1"
pytestmark = pytest.mark.skipif(not PS.exists(), reason="Windows PowerShell required")


def exercise(tmp_path, scenario, *, full=False):
    state = tmp_path / "AgentRF/portable-cpu"
    state.mkdir(parents=True)
    pointer = state / "session.json"
    exe = tmp_path / "AgentRF_Offline/ollama_v0.40.17/cpu_runtime/ollama.exe"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"test fixture only")
    saved = dict(pid=1122, ticks=638000000000000000, exe=str(exe),
                 store=str(tmp_path / "AgentRF_Offline/qwen25_3b_instruct/models"),
                 sha256=hashlib.sha256(exe.read_bytes()).hexdigest().upper(), port=11435)
    if scenario == "legacy":
        del saved["port"]
    if scenario == "wrong-port":
        saved["port"] = 11434
    if scenario != "absent":
        pointer.write_text("{" if scenario == "malformed" else json.dumps(saved))
    original = pointer.read_bytes() if pointer.exists() else None
    # All process, TCP and HTTP calls are mocked inside the isolated helper.
    fake = r"""
$Scenario = $env:Scenario
$script:Started = $false
$script:Reads = 0
function Get-CpuRuntime {
    if ($CheckSessionOnly) { throw 'Unexpected payload check' }
    Join-Path $Offline 'ollama_v0.40.17\cpu_runtime\ollama.exe'
}
function Get-QwenStore {
    if ($CheckSessionOnly) { throw 'Unexpected payload check' }
    Join-Path $Offline 'qwen25_3b_instruct\models'
}
function Test-AgentPortPresent($Number) {
    $script:Reads++
    if ($Scenario -eq 'changed') { Add-Content -LiteralPath $Pointer -Value ' ' }
    if ($Scenario -eq 'race' -and $script:Reads -gt 1) { return $true }
    return ($Scenario -in @('active','conflict'))
}
function Get-Process {
    [CmdletBinding()]param($Id)
    $Stamp = 638000000000000000L
    $File = Join-Path $Offline 'ollama_v0.40.17\cpu_runtime\ollama.exe'
    if ($Id -eq 1122) {
        if ($Scenario -eq 'gone') {
            throw [Management.Automation.ErrorRecord]::new([Exception]::new('Absent'),
                'NoProcessFoundForGivenId,Microsoft.PowerShell.Commands.GetProcessCommand',
                [Management.Automation.ErrorCategory]::ObjectNotFound, $Id)
        }
        if ($Scenario -eq 'unknown') { throw 'Access denied.' }
        if ($Scenario -in @('reused','changed','race','legacy')) { $Stamp++; $File = $null }
    }
    [pscustomobject]@{Id=$Id; StartTime=[datetime]::new($Stamp, [DateTimeKind]::Utc); Path=$File;
                        HasExited=$false; Handle=[intptr]::new($Id)}
}
function Get-AgentListeners {
    $Owner = if ($script:Started) { 3322 } elseif ($Scenario -eq 'conflict') { 9999 } else { 1122 }
    [pscustomobject]@{LocalPort=$Port; LocalAddress='127.0.0.1'; OwningProcess=$Owner}
}
function Start-Process {
    [CmdletBinding()]param($FilePath, $ArgumentList, $WindowStyle, [switch]$PassThru,
                            $WorkingDirectory, $RedirectStandardOutput, $RedirectStandardError)
    if ($CheckSessionOnly) { throw 'Unexpected launch' }
    if ($env:OLLAMA_HOST -ne '127.0.0.1:21435' -or $ArgumentList -ne 'serve') { throw 'Wrong fallback port' }
    $script:Started = $true
    Get-Process -Id 3322 | Add-Member -MemberType ScriptMethod -Name Dispose -Value {} -PassThru
}
function Stop-Process { throw 'Unexpected stop' }
function Invoke-RestMethod {
    [CmdletBinding()]param($Uri, $Method, [switch]$UseBasicParsing, $TimeoutSec, $MaximumRedirection, $ContentType, $Body)
    if ($CheckSessionOnly) { throw 'Unexpected HTTP' }
    if ($Uri -like '*/generate') { return [pscustomobject]@{done=$true} }
    [pscustomobject]@{models=@([pscustomobject]@{name=$Model;digest=$ModelDigest;size_vram=0})}
}
"""
    source = SOURCE.read_text(encoding="utf-8")
    source = source.replace("Local\\AgentRFPortableOllamaCPU11435", "Local\\Test" + uuid.uuid4().hex)
    source = source.replace("$Lock = [Threading.Mutex]", fake + "\n$Lock = [Threading.Mutex]")
    # Never bind an actual port.
    begin = source.index("            $Probe =")
    end = source.index("        }\n        if (-not $Port)", begin)
    source = source[:begin] + "            $Port = $Candidate\n            break\n" + source[end:]
    script = tmp_path / "fake-prepare.ps1"
    script.write_text(source, encoding="utf-8-sig")
    env = dict(os.environ, USERPROFILE=str(tmp_path), LOCALAPPDATA=str(tmp_path), Scenario=scenario)
    assert scenario.isascii() and scenario.replace("-", "").isalnum()
    cmd = [str(PS), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)]
    if not full:
        cmd.append("-CheckSessionOnly")
    out = subprocess.run(cmd, env=env, capture_output=True, timeout=20)
    assert out.returncode == 0, out.stderr.decode(errors="replace")
    return json.loads(out.stdout), pointer, original


@pytest.mark.parametrize(("case", "action"), [
    ("absent", "none"), ("reused", "archived"), ("gone", "archived"), ("legacy", "archived"),
    ("active", "preserved"), ("same-idle", "deferred"), ("unknown", "deferred"),
    ("malformed", "deferred"), ("wrong-port", "deferred"), ("race", "deferred"),
    ("conflict", "deferred"), ("changed", "deferred"),
])
def test_startup_only_archives_proven_stale_session(tmp_path, case, action):
    receipt, pointer, original = exercise(tmp_path, case)
    assert receipt == dict(action=action, status="session_checked", endpoint="http://127.0.0.1:11435")
    previous = list(pointer.parent.glob("*.previous.json"))
    if action == "archived":
        assert not pointer.exists() and len(previous) == 1 and previous[0].read_bytes() == original
    else:
        assert not previous
        if original is None:
            assert not pointer.exists()
        elif case == "changed":
            assert pointer.read_bytes().startswith(original) and pointer.read_bytes() != original
        else:
            assert pointer.read_bytes() == original


@pytest.mark.parametrize("case", ["same-idle", "unknown", "active"])
def test_full_prepare_reuses_only_verified_listeners(tmp_path, case):
    receipt, pointer, original = exercise(tmp_path, case, full=True)
    assert receipt["status"] == "cpu_ready"
    if case == "active":
        assert receipt["pid"] == 1122 and pointer.read_bytes() == original
    else:
        assert receipt["pid"] == 3322 and receipt["endpoint"] == "http://127.0.0.1:21435"
        assert next(pointer.parent.glob("*.previous.json")).read_bytes() == original
        assert json.loads(pointer.read_text(encoding="utf-8-sig"))["port"] == 21435
