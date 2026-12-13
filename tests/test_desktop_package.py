"""Check desktop scripts in PS5 with mocked process and network boundaries."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).parents[1]
PS5 = Path(os.environ.get("WINDIR", "C:/Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"


def builder():
    spec = importlib.util.spec_from_file_location("desktop_package_test", ROOT / "scripts/build_vm_desktop_package.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_launcher(tmp_path, *, elevated=False, repeated=False, canceled=False, corrupt_manifest=False):
    module = builder()
    kit = tmp_path / "private-kit"
    kit.mkdir()
    (kit / "app").mkdir()
    (kit / "app/launch.py").write_text("# Harmless placeholder; process startup is mocked.\n")
    source = module.RUN.replace("__VERIFY__", module.VERIFY.rstrip())
    source = source.replace("$Project = 'C:\\Lab\\AgentRF\\agent_rf'", "$Project = '" + str(ROOT) + "'")
    # Only the OS token probe is substituted; guards and process parameters run unchanged.
    source = source.replace("$IsAdministrator = $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)",
                            "$IsAdministrator = " + ("$true" if elevated else "$false"))
    launcher = kit / "CHAY_AGENT_RF.ps1"
    launcher.write_text(source, encoding="utf-8-sig")
    records = []
    for path in (launcher, kit / "app/launch.py"):
        raw = path.read_bytes()
        records.append({"path":path.relative_to(kit).as_posix(), "size":len(raw), "sha256":hashlib.sha256(raw).hexdigest()})
    manifest = kit / "FILE_MANIFEST.json"
    manifest.write_text(json.dumps({"files":records}), encoding="utf-8")
    digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    if corrupt_manifest:
        manifest.write_bytes(manifest.read_bytes() + b" ")
    wrapper = tmp_path / "mock-launch.ps1"
    wrapper.write_text(r'''param([string]$Launcher,[string]$Digest,[bool]$Canceled=$false,[bool]$Repeated=$false)
$ErrorActionPreference='Stop'
$global:LauncherTestCalls=[Collections.Generic.List[object]]::new()
function Start-Process {
    [CmdletBinding()]param($FilePath,$ArgumentList,$Verb,$WindowStyle,$WorkingDirectory,
                          $RedirectStandardOutput,$RedirectStandardError,[switch]$PassThru)
    $global:LauncherTestCalls.Add([pscustomobject]@{file=$FilePath;args=@($ArgumentList);verb=$Verb;window=$WindowStyle;directory=$WorkingDirectory})
    if($global:LauncherTestCanceled){throw 'Mock UAC canceled'}
    return [pscustomobject]@{Id=12345}
}
if((Get-Command Start-Process).CommandType -ne 'Function'){throw 'Process boundary not mocked'}
$Failure=$null
try {
    if($Repeated){& $Launcher -ManifestHash $Digest -ElevatedRetry}
    else {& $Launcher -ManifestHash $Digest}
} catch {$Failure=$_.Exception.Message + ' @ ' + $_.InvocationInfo.PositionMessage}
[Console]::WriteLine('LAUNCH_FIXTURE:' + ([pscustomobject]@{calls=@($global:LauncherTestCalls);failure=$Failure}|ConvertTo-Json -Compress -Depth 5))
'''.replace("[bool]$Canceled=$false,[bool]$Repeated=$false", "[string]$CancelFlag='no',[string]$RepeatFlag='no'").replace(
        "$ErrorActionPreference='Stop'", "$ErrorActionPreference='Stop'\n$global:LauncherTestCanceled=($CancelFlag -eq 'yes');$Repeated=($RepeatFlag -eq 'yes')"), encoding="utf-8-sig")
    process = subprocess.run([str(PS5), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(wrapper),
                              "-Launcher",str(launcher),"-Digest",digest,"-CancelFlag","yes" if canceled else "no",
                              "-RepeatFlag","yes" if repeated else "no"],capture_output=True)
    assert process.returncode == 0, process.stderr.decode(errors="replace")
    output = process.stdout.decode("utf-8-sig")
    line = next(value for value in output.splitlines() if value.startswith("LAUNCH_FIXTURE:"))
    return json.loads(line.split(":",1)[1])


@pytest.mark.skipif(not PS5.exists(), reason="PS5 native launcher check requires Windows")
def test_normal_shortcut_requests_elevation_after_pins(tmp_path):
    result = run_launcher(tmp_path)
    assert result["failure"] is None
    assert len(result["calls"]) == 1
    call = result["calls"][0]
    assert call["verb"] == "RunAs"
    assert call["window"] == "Hidden"
    assert Path(call["file"]).name == "powershell.exe"
    assert "-ElevatedRetry" in call["args"] and "-ManifestHash" in call["args"]


@pytest.mark.skipif(not PS5.exists(), reason="PS5 native launcher check requires Windows")
def test_elevated_launch_starts_only_visible_app(tmp_path):
    result = run_launcher(tmp_path, elevated=True)
    assert result["failure"] is None and len(result["calls"]) == 1
    call = result["calls"][0]
    assert call["verb"] is None and call["window"] == "Normal"
    assert Path(call["file"]).name in {"python.exe","pythonw.exe"}


@pytest.mark.skipif(not PS5.exists(), reason="PS5 native launcher check requires Windows")
def test_repeated_non_elevated_launch_cannot_loop(tmp_path):
    result = run_launcher(tmp_path, repeated=True)
    assert result["failure"] and "elevation did not complete" in result["failure"]
    assert result["calls"] == []


@pytest.mark.skipif(not PS5.exists(), reason="PS5 native launcher check requires Windows")
def test_canceled_uac_has_no_direct_app_fallback(tmp_path):
    result = run_launcher(tmp_path,canceled=True)
    assert result["failure"] and "canceled or unavailable" in result["failure"]
    assert len(result["calls"]) == 1 and result["calls"][0]["verb"] == "RunAs"


@pytest.mark.skipif(not PS5.exists(), reason="PS5 native launcher check requires Windows")
def test_bad_package_pin_stops_before_uac_or_ui(tmp_path):
    result = run_launcher(tmp_path,corrupt_manifest=True)
    assert result["failure"] and "manifest changed" in result["failure"]
    assert result["calls"] == []


def run_desktop_cpu_helper(tmp_path, scenario, *, model_store_case=None, check_only=False):
    source = builder().cpu_helper().decode("utf-8-sig")
    assert "127.0.0.1:11435" in source, "Packaged desktop helper must use its own endpoint"
    kit = tmp_path / "cpu-kit"
    runs = tmp_path / "runs"
    (kit / "runtime").mkdir(parents=True)
    runs.mkdir()
    executable = kit / "runtime/ollama.exe"
    model_manifest = kit / "models/manifests/registry.ollama.ai/library/qwen2.5/3b-instruct"
    blob_bytes = b"Harmless model blob fixture."
    blob_digest = hashlib.sha256(blob_bytes).hexdigest()
    blob = kit / f"models/blobs/sha256-{blob_digest}"
    fixture_files = {
        executable: b"Inert fixture: every process boundary is mocked.",
        model_manifest: json.dumps({"layers": [{"digest": f"sha256:{blob_digest}", "size": len(blob_bytes)}]}).encode(),
        blob: blob_bytes,
    }
    records = []
    for path, raw in fixture_files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        records.append({"path": path.relative_to(kit).as_posix(), "size": len(raw),
                        "sha256": hashlib.sha256(raw).hexdigest()})
    model_digest = hashlib.sha256(fixture_files[model_manifest]).hexdigest()
    manifest = json.dumps({"files": records}).encode()
    kit_digest = hashlib.sha256(manifest).hexdigest()
    (kit / "FILE_MANIFEST.json").write_bytes(manifest)
    cache_json = b'{"ollama_version":"0.40.17","kv":{"general.architecture":"qwen2"},"omitted":["tokenizer.ggml.tokens"]}'
    cache_name = f"sha256-{blob_digest}.json"
    temp_name = ".gguf-metadata-123459876.tmp"
    cache_paths = {
        "valid-cache": [f"metadata/{cache_name}", f"metadata/{temp_name}"],
        "unbound-digest": [f"metadata/sha256-{'0' * 64}.json"],
        "nested-cache": [f"metadata/extra/{cache_name}"],
        "misplaced-temp": [f"blobs/{temp_name}"],
        "tampered-blob": [f"metadata/{cache_name}"],
    }.get(model_store_case, [])
    for relative in cache_paths:
        cache_path = kit / "models" / relative
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_bytes(cache_json)
    if model_store_case == "tampered-blob":
        blob.write_bytes(b"X" + blob_bytes[1:])
    legacy_pointer = kit / "server_session.json"
    legacy_pointer.write_text("Unrelated legacy server record\n", encoding="utf-8")
    pointer = kit / "desktop_server_session.json"
    process_start_ticks = 639318528000000000
    if scenario not in {"fresh", "slow-start", "conflict", "reserved"}:
        pointer.write_text(json.dumps({
            "status": "cpu_ready", "pid": 54321, "executable": str(executable),
            "start_time_ticks": process_start_ticks + 1 if scenario == "stale" else process_start_ticks,
            "endpoint": "http://127.0.0.1:11435", "models": str(kit / "models"),
            "manifest_sha256": model_digest, "kit_manifest_sha256": kit_digest,
            "model": "qwen2.5:3b-instruct", "version": "0.40.17", "size_vram": 0, "warmup_ready": True,
        }), encoding="utf-8")
    if scenario == "fallback-owned":
        alternative = json.loads(pointer.read_bytes())
        alternative.update(endpoint="http://127.0.0.1:21435", pid=54322)
        pointer.with_name("desktop_server_session.21435.json").write_text(json.dumps(alternative))
    if scenario == "bad-record":
        pointer.write_text('{"pid":1}')
    if scenario == "bad-manifest":
        (kit / "FILE_MANIFEST.json").write_bytes(manifest + b" ")
    old_pointer = pointer.read_bytes() if pointer.exists() else None
    source = source.replace(r"C:\Lab\AgentRF\ollama-cpu-kit-9af854af141e4f028cb54e658e4142d7", str(kit).replace("'", "''"))
    source = source.replace(r"C:\Lab\AgentRF\runs", str(runs).replace("'", "''"))
    source = source.replace("482dd42351f252b48c718b6bccadb93cbe7cccc512229f33fe1f21fa9275887c", kit_digest)
    source = source.replace("357c53fb659c5076de1d65ccb0b397446227b71a42be9d1603d46168015c9e4b", model_digest)
    # Never bind a real port. Preserve the slot selection logic on all hosts.
    start = source.index("    function Test-DesktopBind {")
    end = source.index("    function Start-DesktopSession {", start)
    source = source[:start] + """    function Test-DesktopBind {
        if ($CheckOnly) { throw 'A startup check must not bind a port.' }
        return ($Scenario -ne 'reserved' -or $Port -ne 11435)
    }
""" + source[end:]
    helper = tmp_path / "PREPARE_OLLAMA_CPU.ps1"
    helper.write_text(source, encoding="utf-8-sig")
    wrapper = tmp_path / "mock-cpu.ps1"
    wrapper.write_text(r'''param($Helper, $Scenario, $Executable, $ModelDigest, [long]$ProcessStartTicks, [switch]$CheckOnly)
$ErrorActionPreference = 'Stop'
$global:DesktopCpuTest = [pscustomobject]@{ started=$false; newPid=0; starts=@(); stops=@(); urls=@(); listener_reads=0 }
$sessionPid = 54321
$startedAt = [DateTime]::new($ProcessStartTicks, [DateTimeKind]::Utc)
function Get-NetTCPConnection {
    [CmdletBinding()]param([int]$LocalPort, $State)
    if ($LocalPort -notin @(11435,21435,31435) -or $State -ne 'Listen') { throw 'Unexpected fixture listener query.' }
    $global:DesktopCpuTest.listener_reads++
    $listeners = @([pscustomobject]@{ LocalPort=11434; LocalAddress='127.0.0.1'; OwningProcess=48001 })
    if ($global:DesktopCpuTest.started) {
        $HostPort = [int]($global:DesktopCpuTest.starts[-1].host_env.Split(':')[-1])
        $listeners += [pscustomobject]@{ LocalPort=$HostPort; LocalAddress='127.0.0.1'; OwningProcess=$global:DesktopCpuTest.newPid }
    } elseif ($Scenario -eq 'conflict' -or ($Scenario -eq 'late-listener' -and $global:DesktopCpuTest.listener_reads -gt 1)) {
        $listeners += [pscustomobject]@{ LocalPort=11435; LocalAddress='127.0.0.1'; OwningProcess=48002 }
    } elseif ($Scenario -in @('owned','stale') -or ($Scenario -eq 'returning' -and $global:DesktopCpuTest.listener_reads -gt 1)) {
        $listeners += [pscustomobject]@{ LocalPort=11435; LocalAddress='127.0.0.1'; OwningProcess=$sessionPid }
    } elseif ($Scenario -eq 'fallback-owned') {
        $listeners += [pscustomobject]@{ LocalPort=21435; LocalAddress='127.0.0.1'; OwningProcess=54322 }
    } elseif ($Scenario -in @('busy-first','all-busy')) {
        $listeners += [pscustomobject]@{ LocalPort=21435; LocalAddress='127.0.0.1'; OwningProcess=48003 }
        if ($Scenario -eq 'all-busy') {
            $listeners += [pscustomobject]@{ LocalPort=31435; LocalAddress='127.0.0.1'; OwningProcess=48004 }
        }
    } elseif ($Scenario -eq 'file-change' -and $global:DesktopCpuTest.listener_reads -gt 1) {
        $SavedFile = Join-Path (Split-Path -Parent (Split-Path -Parent $Executable)) 'desktop_server_session.json'
        [IO.File]::AppendAllText($SavedFile, ' ')
    }
    $listeners | Where-Object { $_.LocalPort -eq $LocalPort }
}
function Get-CimInstance {
    [CmdletBinding()]param($ClassName, $OperationTimeoutSec)
    if ($ClassName -ne 'Win32_OperatingSystem' -or $OperationTimeoutSec -gt 5) { throw 'Wrong OS probe' }
    if ($Scenario -eq 'previous-boot') { return [pscustomobject]@{LastBootUpTime=$startedAt.AddMinutes(10)} }
    throw 'No access to CIM in this fixture.'
}
function Get-Process {
    [CmdletBinding()]param($Id)
    if (($global:DesktopCpuTest.started -and $Id -eq $global:DesktopCpuTest.newPid) -or
        ($Scenario -eq 'fallback-owned' -and $Id -eq 54322)) {
        return [pscustomobject]@{ Id=$Id; Path=$Executable; StartTime=$startedAt;
            HasExited=$false; Handle=[IntPtr]::new($Id) }
    }
    if ($Id -ne $sessionPid) { throw 'Unexpected PID.' }
    if ($Scenario -eq 'gone') {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [ArgumentException]::new('gone'), 'NoProcessFoundForGivenId',
            [Management.Automation.ErrorCategory]::ObjectNotFound, $Id))
    }
    if ($Scenario -in @('previous-boot','uncertain')) { return [pscustomobject]@{ Id=$Id; Path=$null; StartTime=$null } }
    if ($Scenario -in @('reused','late-listener','file-change')) {
        return [pscustomobject]@{ Id=$Id; Path=$null; StartTime=$startedAt.AddSeconds(3) }
    }
    return [pscustomobject]@{ Id=$sessionPid; Path=$Executable; StartTime=$startedAt;
        HasExited=$false; Handle=[IntPtr]::new($sessionPid) }
}
function Start-Process {
    [CmdletBinding()]param($FilePath,$ArgumentList,$WindowStyle,$WorkingDirectory,
                           $RedirectStandardOutput,$RedirectStandardError,[switch]$PassThru)
    $global:DesktopCpuTest.starts += [pscustomobject]@{ file=$FilePath; args=@($ArgumentList); window=$WindowStyle;
        host_env=$env:OLLAMA_HOST; models=$env:OLLAMA_MODELS; stdout=$RedirectStandardOutput; stderr=$RedirectStandardError }
    $global:DesktopCpuTest.started = $true
    $global:DesktopCpuTest.newPid = if ($env:OLLAMA_HOST -eq '127.0.0.1:11435') { $sessionPid } else { 54322 }
    Get-Process -Id $global:DesktopCpuTest.newPid
}
function Stop-Process {
    [CmdletBinding()]param($Id,$InputObject,[switch]$Force)
    $global:DesktopCpuTest.stops += @($Id, $InputObject.Id) | Where-Object { $null -ne $_ }
    throw 'Unexpected fixture stop.'
}
function Invoke-RestMethod {
    [CmdletBinding()]param($Uri,$Method,$Body,$ContentType,$TimeoutSec,$MaximumRedirection,[switch]$UseBasicParsing)
    $global:DesktopCpuTest.urls += $Uri.ToString()
    if ($Uri.ToString() -notmatch '^http://127\.0\.0\.1:(11435|21435|31435)/api/') { throw 'Unexpected fixture endpoint.' }
    if (-not $UseBasicParsing -or $MaximumRedirection -ne 0) { throw 'Unsafe fixture HTTP settings.' }
    $model = [pscustomobject]@{name='qwen2.5:3b-instruct'; digest="sha256:$ModelDigest"; size_vram=0}
    switch (([uri]$Uri).AbsolutePath) {
        '/api/version' {
            if ($Scenario -eq 'slow-start' -and @($global:DesktopCpuTest.urls | Where-Object { $_ -like '*/api/version' }).Count -eq 1) {
                throw [Net.WebException]::new('synthetic startup transport timeout', [Net.WebExceptionStatus]::Timeout)
            }
            return [pscustomobject]@{version='0.40.17'}
        }
        '/api/tags' { return [pscustomobject]@{models=@($model)} }
        '/api/show' { return [pscustomobject]@{capabilities=@('tools')} }
        '/api/chat' { return [pscustomobject]@{message=[pscustomobject]@{content='{"ready":true}'}} }
        '/api/ps' { return [pscustomobject]@{models=@($model)} }
        default { throw 'Unexpected fixture API route.' }
    }
}
function Start-Sleep { param($Seconds,$Milliseconds) }
foreach ($Name in @('Start-Process','Stop-Process','Get-Process','Get-NetTCPConnection','Get-CimInstance','Invoke-RestMethod','Start-Sleep')) {
    if ((Get-Command $Name).CommandType -ne 'Function') { throw "Unmocked fixture boundary: $Name" }
}
$failure = $null
$ready = $null
try {
    $output = @(& $Helper -CheckSessionOnly:$CheckOnly)
    if ($output.Count -ne 1) { throw 'Expected one receipt.' }
    $ready = $output[-1] | ConvertFrom-Json
} catch { $failure = $_.Exception.Message + ' @ ' + $_.InvocationInfo.PositionMessage }
[Console]::WriteLine('CPU_FIXTURE:' + ([pscustomobject]@{ failure=$failure; ready=$ready;
    calls=$global:DesktopCpuTest; host_after=$env:OLLAMA_HOST } | ConvertTo-Json -Compress -Depth 7))
''', encoding="utf-8-sig")
    proc = subprocess.run([str(PS5), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(wrapper),
                           "-Helper", str(helper), "-Scenario", scenario, "-Executable", str(executable),
                           "-ModelDigest", model_digest, "-ProcessStartTicks", str(process_start_ticks),
                           *(["-CheckOnly"] if check_only else [])],
                          capture_output=True, timeout=20, env={**os.environ, "OLLAMA_HOST": "fixture-original-host"})
    assert proc.returncode == 0, proc.stderr.decode(errors="replace")
    lines = proc.stdout.decode("utf-8-sig").splitlines()
    structured = next((line.split(":", 1)[1] for line in lines if line.startswith("CPU_FIXTURE:")), None)
    assert structured is not None, proc.stdout.decode(errors="replace")
    result = json.loads(structured)
    result.update(result.pop("calls"))
    assert legacy_pointer.read_text(encoding="utf-8") == "Unrelated legacy server record\n"
    for relative in cache_paths:
        assert (kit / "models" / relative).read_bytes() == cache_json
    return result, pointer, old_pointer


@pytest.mark.skipif(not PS5.exists(), reason="PS5 CPU helper check requires Windows")
def test_desktop_cpu_helper_starts_on_11435_with_legacy_listener_present(tmp_path):
    audit, pointer, _ = run_desktop_cpu_helper(tmp_path, "fresh")
    assert audit["failure"] is None
    assert audit["listener_reads"] >= 2 and audit["stops"] == []
    assert len(audit["starts"]) == 1
    started = audit["starts"][0]
    assert Path(started["file"]) == tmp_path / "cpu-kit/runtime/ollama.exe"
    assert started["args"] == ["serve"] and started["window"] == "Hidden"
    assert started["host_env"] == "127.0.0.1:11435"
    assert Path(started["models"]) == tmp_path / "cpu-kit/models"
    assert audit["host_after"] == "fixture-original-host"
    assert {url.rsplit("/", 1)[1] for url in audit["urls"]} == {"version", "tags", "show", "chat", "ps"}
    record = json.loads(pointer.read_text(encoding="utf-8-sig"))
    assert record["status"] == audit["ready"]["status"] == "cpu_ready"
    assert record["endpoint"] == audit["ready"]["endpoint"] == "http://127.0.0.1:11435"
    assert record["pid"] == audit["ready"]["pid"] == 54321


@pytest.mark.skipif(not PS5.exists(), reason="PS5 CPU helper check requires Windows")
def test_desktop_cpu_helper_retries_version_after_transient_startup_timeout(tmp_path):
    audit, pointer, _ = run_desktop_cpu_helper(tmp_path, "slow-start")
    assert audit["failure"] is None
    assert len(audit["starts"]) == 1 and audit["stops"] == []
    assert audit["urls"][:2] == ["http://127.0.0.1:11435/api/version"] * 2
    assert audit["ready"]["status"] == "cpu_ready" and pointer.is_file()


@pytest.mark.skipif(not PS5.exists(), reason="PS5 CPU helper check requires Windows")
def test_desktop_cpu_helper_reuses_only_owned_11435_session(tmp_path):
    audit, pointer, old_pointer = run_desktop_cpu_helper(tmp_path, "owned")
    assert audit["failure"] is None
    assert audit["starts"] == audit["stops"] == []
    assert audit["ready"]["pid"] == 54321 and pointer.read_bytes() == old_pointer
    assert {url.rsplit("/", 1)[1] for url in audit["urls"]} == {"version", "tags", "ps"}


@pytest.mark.skipif(not PS5.exists(), reason="PS5 CPU helper check requires Windows")
@pytest.mark.parametrize("scenario,error", [
    ("conflict", "Port 11435 is occupied by an unrecorded listener"),
    ("stale", "PID, executable, or start time differs"),
])
def test_desktop_cpu_helper_refuses_unverified_11435_owner(tmp_path, scenario, error):
    audit, pointer, old_pointer = run_desktop_cpu_helper(tmp_path, scenario)
    assert audit["failure"] and error in audit["failure"]
    assert audit["listener_reads"] >= 1
    assert audit["starts"] == audit["stops"] == audit["urls"] == []
    assert audit["ready"] is None
    if old_pointer is None:
        assert not pointer.exists()
    else:
        assert pointer.read_bytes() == old_pointer


@pytest.mark.skipif(not PS5.exists(), reason="PS5 CPU helper check requires Windows")
@pytest.mark.parametrize("scenario,starts", [("fresh", 1), ("owned", 0)])
def test_desktop_cpu_helper_accepts_ollama_metadata_for_pinned_blob(tmp_path, scenario, starts):
    audit, pointer, old_pointer = run_desktop_cpu_helper(tmp_path, scenario, model_store_case="valid-cache")
    assert audit["failure"] is None
    assert audit["ready"]["status"] == "cpu_ready"
    assert len(audit["starts"]) == starts and audit["stops"] == []
    if old_pointer is None:
        assert pointer.is_file()
    else:
        assert pointer.read_bytes() == old_pointer


@pytest.mark.skipif(not PS5.exists(), reason="PS5 CPU helper check requires Windows")
@pytest.mark.parametrize("case,error", [
    ("unbound-digest", "Unpinned file"),
    ("nested-cache", "Unexpected directory in the model metadata cache"),
    ("misplaced-temp", "Unpinned file"),
    ("tampered-blob", "Pinned CPU kit file checksum changed: models/blobs/sha256-"),
])
def test_desktop_cpu_helper_rejects_unpinned_content_before_process_activity(tmp_path, case, error):
    audit, pointer, _ = run_desktop_cpu_helper(tmp_path, "fresh", model_store_case=case)
    assert audit["failure"] and error in audit["failure"]
    assert audit["listener_reads"] == 0
    assert audit["starts"] == audit["stops"] == audit["urls"] == []
    assert not pointer.exists()


@pytest.mark.skipif(not PS5.exists(), reason="Windows PowerShell 5 required")
@pytest.mark.parametrize("scenario,action", [
    ("fresh", "none"), ("owned", "preserved"), ("gone", "archived"),
    ("reused", "archived"), ("previous-boot", "archived"),
    ("uncertain", "deferred"), ("matching", "deferred"),
])
def test_startup_session_check_avoids_model_or_process_start(tmp_path, scenario, action):
    audit, pointer, old = run_desktop_cpu_helper(
        tmp_path, scenario, model_store_case="tampered-blob", check_only=True)
    assert not audit["failure"]
    assert audit["ready"] == {"status": "session_checked", "action": action, "endpoint": "http://127.0.0.1:11435"}
    assert audit["starts"] == audit["stops"] == audit["urls"] == []
    archived = list(pointer.parent.glob("desktop_server_session.previous-*.json"))
    if action == "archived":
        assert not pointer.exists() and len(archived) == 1 and archived[0].read_bytes() == old
    else:
        assert not archived and (pointer.read_bytes() if pointer.exists() else None) == old


@pytest.mark.skipif(not PS5.exists(), reason="Windows PowerShell 5 required")
@pytest.mark.parametrize("scenario", ["bad-record", "bad-manifest", "file-change", "late-listener"])
def test_desktop_startup_preserves_untrusted_or_changed_session(tmp_path, scenario):
    audit, pointer, old = run_desktop_cpu_helper(tmp_path, scenario, check_only=True)
    assert audit["failure"] and audit["ready"] is None
    assert audit["starts"] == audit["stops"] == audit["urls"] == []
    assert pointer.read_bytes() == old + (b" " if scenario == "file-change" else b"")
    assert not list(pointer.parent.glob("desktop_server_session.previous-*.json"))


@pytest.mark.skipif(not PS5.exists(), reason="Windows PowerShell 5 required")
@pytest.mark.parametrize("scenario,port,starts", [
    ("matching", 21435, 1), ("uncertain", 21435, 1), ("returning", 11435, 0),
    ("fallback-owned", 21435, 0), ("busy-first", 31435, 1), ("reserved", 21435, 1),
])
def test_desktop_full_prepare_prefers_verified_session_and_preserves_original(tmp_path, scenario, port, starts):
    audit, pointer, old = run_desktop_cpu_helper(tmp_path, scenario)
    assert not audit["failure"]
    assert audit["ready"]["endpoint"] == f"http://127.0.0.1:{port}"
    assert len(audit["starts"]) == starts and audit["stops"] == []
    assert all(url.startswith(f"http://127.0.0.1:{port}/api/") for url in audit["urls"])
    assert (pointer.read_bytes() if pointer.exists() else None) == old
    if port != 11435:
        record = json.loads(pointer.with_name(f"desktop_server_session.{port}.json").read_text(encoding="utf-8-sig"))
        assert record["pid"] == audit["ready"]["pid"] == 54322
        assert record["endpoint"] == audit["ready"]["endpoint"]


@pytest.mark.skipif(not PS5.exists(), reason="Windows PowerShell 5 required")
def test_desktop_prepare_no_free_fallback_never_kills_any_process(tmp_path):
    audit, pointer, old = run_desktop_cpu_helper(tmp_path, "all-busy")
    assert "No available private Ollama port" in audit["failure"]
    assert pointer.read_bytes() == old and audit["ready"] is None
    assert audit["starts"] == audit["stops"] == audit["urls"] == []


@pytest.mark.skipif(not PS5.exists(), reason="Windows PowerShell 5 required")
def test_desktop_prepare_independently_recovers_recycled_pid(tmp_path):
    audit, pointer, old = run_desktop_cpu_helper(tmp_path, "reused")
    assert not audit["failure"] and len(audit["starts"]) == 1 and not audit["stops"]
    assert audit["ready"]["endpoint"] == "http://127.0.0.1:11435"
    [archived] = pointer.parent.glob("desktop_server_session.previous-*.json")
    assert archived.read_bytes() == old and pointer.read_bytes() != old
