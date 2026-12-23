param([switch]$CheckSessionOnly)
& {
    $ErrorActionPreference = 'Stop'
    Import-Module Microsoft.PowerShell.Utility -Scope Local
    $CpuKit = 'C:\Lab\AgentRF\ollama-cpu-kit-9af854af141e4f028cb54e658e4142d7'
    $KitManifestHash = '482dd42351f252b48c718b6bccadb93cbe7cccc512229f33fe1f21fa9275887c'
    $Version = '0.40.17'
    $Model = 'qwen2.5:3b-instruct'
    $ModelDigest = '357c53fb659c5076de1d65ccb0b397446227b71a42be9d1603d46168015c9e4b'
    $PrimaryEndpoint = 'http://127.0.0.1:11435'
    $PrimaryPort = ([uri]$PrimaryEndpoint).Port
    $Ports = @($PrimaryPort, 21435, 31435)
    $Runs = 'C:\Lab\AgentRF\runs'
    $Executable = Join-Path $CpuKit 'runtime\ollama.exe'
    $Models = Join-Path $CpuKit 'models'
    $Metadata = Join-Path $Models 'metadata'

    function Assert-PlainDirectory([string]$Path) {
        $Directory = Get-Item -LiteralPath $Path -Force
        if (-not $Directory.PSIsContainer -or ($Directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw ('Expected a regular CPU kit or run directory: ' + $Path)
        }
    }

    function Test-GeneratedMetadata([IO.FileInfo]$File, [hashtable]$Pins) {
        # Ollama v0.40.17 server/gguf_metadata.go writes these cache files next to pinned blobs.
        if ($File.DirectoryName -ine $Metadata) { return $false }
        if ($File.Name -cmatch '\A(sha256-[0-9a-f]{64})\.json\z') {
            $Blob = Join-Path $Models ('blobs\' + $Matches[1])
            return $Pins.ContainsKey($Blob)
        }
        return ($File.Name -cmatch '\A\.gguf-metadata-(0|[1-9][0-9]{0,9})\.tmp\z' -and
            [long]$Matches[1] -le [uint32]::MaxValue)
    }

    function Assert-PinnedPayload([string]$Path, [hashtable]$Pins) {
        Assert-PlainDirectory $Path
        foreach ($Member in Get-ChildItem -LiteralPath $Path -Force) {
            if ($Member.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw ('Redirected member in the pinned CPU payload: ' + $Member.FullName)
            }
            if ($Member.PSIsContainer) {
                if ($Path -ieq $Metadata) { throw ('Unexpected directory in the model metadata cache: ' + $Member.FullName) }
                Assert-PinnedPayload $Member.FullName $Pins
            } elseif (-not $Pins.ContainsKey($Member.FullName) -and -not (Test-GeneratedMetadata $Member $Pins)) {
                throw ('Unpinned file in the CPU runtime or model store: ' + $Member.FullName)
            }
        }
    }

    function Assert-KitManifest {
        $Lab = Split-Path -Parent $CpuKit
        Assert-PlainDirectory (Split-Path -Parent $Lab)
        Assert-PlainDirectory $Lab
        Assert-PlainDirectory $CpuKit
        $ManifestPath = Join-Path $CpuKit 'FILE_MANIFEST.json'
        $ManifestInfo = Get-Item -LiteralPath $ManifestPath -Force
        if ($ManifestInfo.PSIsContainer -or ($ManifestInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            (Get-FileHash -LiteralPath $ManifestPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $KitManifestHash) {
            throw 'Original CPU kit manifest changed.'
        }
    }

    function Assert-KitFiles {
        Assert-KitManifest
        $ManifestPath = Join-Path $CpuKit 'FILE_MANIFEST.json'
        $Manifest = Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
        $Pins = @{}
        $Directories = @{}
        $Directories[$CpuKit] = $true
        foreach ($Item in $Manifest.files) {
            if ($Item.path -match '(^|/)\.\.?(/|$)|[:\\]' -or $Item.path.StartsWith('/')) {
                throw 'Unsafe pinned CPU kit member path.'
            }
            $Path = Join-Path $CpuKit ($Item.path.Replace('/', '\'))
            $Parent = Split-Path -Parent $Path
            while (-not $Directories.ContainsKey($Parent)) {
                Assert-PlainDirectory $Parent
                $Directories[$Parent] = $true
                $Parent = Split-Path -Parent $Parent
            }
            $Info = Get-Item -LiteralPath $Path -Force
            if ($Info.PSIsContainer -or ($Info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $Info.Length -ne $Item.size) {
                throw ('Pinned CPU kit file type/size changed: ' + $Item.path)
            }
            if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Item.sha256) {
                throw ('Pinned CPU kit file checksum changed: ' + $Item.path)
            }
            $Pins[$Info.FullName] = $true
        }
        if (-not $Pins.ContainsKey($Executable)) { throw 'The pinned CPU kit is missing its runtime executable.' }
        Assert-PinnedPayload (Split-Path -Parent $Executable) $Pins
        Assert-PinnedPayload $Models $Pins
    }

    function Get-DesktopListeners {
        try {
            Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction Stop | Where-Object LocalPort -eq $Port
        } catch {
            if ($_.FullyQualifiedErrorId -cne 'CmdletizationQuery_NotFound,Get-NetTCPConnection') { throw }
        }
    }

    function Test-ServerIdentity([object]$Current, [object]$Record) {
        return ($null -ne $Current -and $Current.Id -eq [int]$Record.pid -and
            $Current.Path -ieq $Executable -and $Current.StartTime.ToUniversalTime().Ticks -eq [long]$Record.start_time_ticks)
    }

    function Assert-OwnedProcess([object]$Record) {
        $Current = Get-Process -Id ([int]$Record.pid) -ErrorAction Stop
        if (-not (Test-ServerIdentity $Current $Record)) {
            throw 'Desktop Ollama PID, executable, or start time differs. Inspect the desktop session and logs.'
        }
    }

    function Assert-OwnedListener([object]$Record) {
        Assert-OwnedProcess $Record
        $Listeners = @(Get-DesktopListeners)
        if ($Listeners.Count -ne 1 -or $Listeners[0].LocalAddress -cne '127.0.0.1' -or $Listeners[0].OwningProcess -ne [int]$Record.pid) {
            throw ('Port ' + $Port + ' does not have the recorded desktop-only loopback listener.')
        }
    }

    function Invoke-OwnedRequest([object]$Record, [string]$Route, [int]$TimeoutSec, [string]$Body) {
        Assert-OwnedListener $Record
        $Parameters = @{
            Uri=($Endpoint + '/api/' + $Route); Method='Get'; TimeoutSec=$TimeoutSec;
            MaximumRedirection=0; UseBasicParsing=$true; ErrorAction='Stop'
        }
        if ($Body) {
            $Parameters.Method = 'Post'
            $Parameters.ContentType = 'application/json'
            $Parameters.Body = $Body
        }
        Invoke-RestMethod @Parameters
    }

    function Assert-Version([object]$Record, [int]$TimeoutSec = 10) {
        $Reply = Invoke-OwnedRequest $Record 'version' $TimeoutSec
        if ($Reply.version -cne $Version) { throw 'Desktop Ollama runtime version differs from the pinned version.' }
    }

    function Wait-OwnedVersion([object]$Record) {
        # The bundled server can own the socket before it is ready to answer HTTP.
        $Transient = @([Net.WebExceptionStatus]::Timeout, [Net.WebExceptionStatus]::ConnectFailure,
            [Net.WebExceptionStatus]::ConnectionClosed, [Net.WebExceptionStatus]::ReceiveFailure)
        $Deadline = [Diagnostics.Stopwatch]::StartNew()
        do {
            Assert-OwnedProcess $Record
            if (@(Get-DesktopListeners).Count -gt 0) {
                try {
                    Assert-Version $Record 3
                    return
                } catch [Net.WebException] {
                    if ($_.Exception.Status -notin $Transient) { throw }
                }
            }
            Start-Sleep -Milliseconds 500
        } while ($Deadline.Elapsed.TotalSeconds -lt 45)
        throw 'The owned desktop Ollama server did not answer the version probe in time.'
    }

    function Assert-ModelTag([object]$Record) {
        $Tags = Invoke-OwnedRequest $Record 'tags' 10
        $Matching = @($Tags.models | Where-Object { $_.name -ceq $Model -and ($_.digest -replace '^sha256:', '') -ceq $ModelDigest })
        if ($Matching.Count -ne 1) { throw 'The pinned offline model tag and digest are missing.' }
    }

    function Test-ResidentCPU([object]$Record, [switch]$RequireResident) {
        $Reply = Invoke-OwnedRequest $Record 'ps' 10
        if ($null -eq $Reply -or $Reply.models -isnot [array]) { throw 'Invalid desktop Ollama residency response.' }
        $Resident = $Reply.models
        if ($Resident.Count -eq 0 -and -not $RequireResident) { return $false }
        if ($Resident.Count -ne 1 -or $Resident[0].name -cne $Model -or
            ($Resident[0].digest -replace '^sha256:', '') -cne $ModelDigest -or
            ($Resident[0].size_vram -isnot [int] -and $Resident[0].size_vram -isnot [long]) -or $Resident[0].size_vram -ne 0) {
            throw 'The resident model must be the pinned CPU-only model with size_vram=0.'
        }
        return $true
    }

    function Read-SessionBytes {
        $Info = Get-Item -LiteralPath $Pointer -Force
        if ($Info.PSIsContainer -or ($Info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $Info.Length -gt 16384) {
            throw 'Unrecognized desktop Ollama session file. Preserve it for review.'
        }
        return [Convert]::ToBase64String([IO.File]::ReadAllBytes($Pointer))
    }

    function Read-DesktopSession([string]$Snapshot) {
        $Text = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Snapshot)).TrimStart([char]0xFEFF)
        $Record = $Text | ConvertFrom-Json
        if ($Record -isnot [pscustomobject] -or ($Record.pid -isnot [int] -and $Record.pid -isnot [long]) -or
            $Record.pid -le 0 -or $Record.pid -gt [int]::MaxValue -or
            $Record.start_time_ticks -isnot [long] -or $Record.start_time_ticks -le 0 -or $Record.endpoint -cne $Endpoint -or
            $Record.executable -ine $Executable -or $Record.models -ine $Models -or $Record.version -cne $Version -or
            $Record.model -cne $Model -or $Record.manifest_sha256 -cne $ModelDigest -or $Record.kit_manifest_sha256 -cne $KitManifestHash -or
            $Record.status -cne 'cpu_ready' -or ($Record.size_vram -isnot [int] -and $Record.size_vram -isnot [long]) -or $Record.size_vram -ne 0 -or
            $Record.warmup_ready -isnot [bool] -or -not $Record.warmup_ready) {
            throw 'Unrecognized desktop Ollama session record. Preserve it for review.'
        }
        return $Record
    }

    function Test-SessionEnded([object]$Record) {
        # A recycled PID may belong to a protected Windows process. Lack of
        # access to its path alone never proves that our server has exited.
        try {
            $Current = Get-Process -Id ([int]$Record.pid) -ErrorAction Stop
            if ($null -ne $Current -and $Current.Id -eq $Record.pid) {
                $Start = $Current.StartTime
                if ($Start -is [datetime] -and $Start.Ticks -gt 0) {
                    return ($Start.ToUniversalTime().Ticks -ne $Record.start_time_ticks)
                }
            }
        } catch {
            if ($_.FullyQualifiedErrorId -like 'NoProcessFoundForGivenId,*') { return $true }
        }
        try {
            $Boot = (Get-CimInstance -ClassName Win32_OperatingSystem -OperationTimeoutSec 3 -ErrorAction Stop).LastBootUpTime
            return ($Boot -is [datetime] -and $Boot.ToUniversalTime().Ticks -gt $Record.start_time_ticks)
        } catch { return $false }
    }

    function Get-DesktopSlot {
        if (-not (Test-Path -LiteralPath $Pointer)) {
            return @{ action='none' }
        }
        $Snapshot = Read-SessionBytes
        $Record = Read-DesktopSession $Snapshot
        $Listening = @(Get-DesktopListeners).Count -gt 0
        if (-not $Listening -and (Test-SessionEnded $Record)) {
            # Only the pointer is archived. The before/after bytes, listener,
            # pinned manifest and same mutex protect against overlapping calls.
            Assert-KitManifest
            if (@(Get-DesktopListeners).Count -or (Read-SessionBytes) -cne $Snapshot) {
                throw 'Desktop session changed during recovery. Retry after the active run finishes.'
            }
            $History = Join-Path $CpuKit ('desktop_server_session.previous-' + [guid]::NewGuid().ToString('N') + '.json')
            [IO.File]::Move($Pointer, $History)
            return @{ action='archived' }
        }
        if (-not $Listening -and -not $CheckSessionOnly) {
            # An interrupted warm-up may still be opening the socket.
            Start-Sleep -Milliseconds 500
            $Listening = @(Get-DesktopListeners).Count -gt 0
        }
        if ($Listening) {
            return @{ action='preserved'; record=$Record }
        }
        # The process could still exist. Keep this port and pointer untouched.
        return @{ action='deferred' }
    }

    function Get-SessionPointer([int]$Number) {
        if ($Number -eq $PrimaryPort) { return (Join-Path $CpuKit 'desktop_server_session.json') }
        return (Join-Path $CpuKit ("desktop_server_session.$Number.json"))
    }

    function Test-DesktopBind {
        # An excluded Windows port has no listener but cannot be bound.
        $Probe = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $Port)
        try {
            $Probe.ExclusiveAddressUse = $true
            $Probe.Start()
            return $true
        } catch [Net.Sockets.SocketException] {
            return $false
        } finally { $Probe.Stop() }
    }

    function Start-DesktopSession {
        Assert-PlainDirectory $Runs
        $Run = Join-Path $Runs ('ollama-desktop-cpu-server-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $Run | Out-Null
        $Stdout = Join-Path $Run 'stdout.log'
        $Stderr = Join-Path $Run 'stderr.log'
        $RunRecord = Join-Path $Run 'desktop_server_session.json'
        $Settings = @{
            OLLAMA_HOST=([uri]$Endpoint).Authority; OLLAMA_MODELS=$Models; OLLAMA_NO_CLOUD='1'; OLLAMA_NOPRUNE='1';
            OLLAMA_NUM_PARALLEL='1'; OLLAMA_MAX_LOADED_MODELS='1'; OLLAMA_CONTEXT_LENGTH='4096';
            CUDA_VISIBLE_DEVICES='-1'; GGML_VK_VISIBLE_DEVICES='-1'
        }
        $Saved = @{}
        $Process = $null
        $Record = $null
        try {
            try {
                foreach ($Name in $Settings.Keys) {
                    $Saved[$Name] = [Environment]::GetEnvironmentVariable($Name, 'Process')
                    [Environment]::SetEnvironmentVariable($Name, $Settings[$Name], 'Process')
                }
                if (@(Get-DesktopListeners).Count -ne 0) { throw ('Port ' + $Port + ' is occupied. No process was stopped.') }
                $Process = Start-Process -FilePath $Executable -ArgumentList @('serve') -WorkingDirectory (Split-Path -Parent $Executable) -WindowStyle Hidden -RedirectStandardOutput $Stdout -RedirectStandardError $Stderr -PassThru
                # Keep the original process handle alive so cleanup cannot target a recycled PID.
                $null = $Process.Handle
                $Record = [ordered]@{
                    status='starting'; endpoint=$Endpoint; pid=$Process.Id; executable=$Executable;
                    start_time_ticks=$Process.StartTime.ToUniversalTime().Ticks; models=$Models; stdout=$Stdout;
                    stderr=$Stderr; run=$Run; version=$Version; model=$Model; manifest_sha256=$ModelDigest;
                    kit_manifest_sha256=$KitManifestHash
                }
            } finally {
                foreach ($Name in $Saved.Keys) { [Environment]::SetEnvironmentVariable($Name, $Saved[$Name], 'Process') }
            }
            $Record | ConvertTo-Json | Set-Content -LiteralPath $RunRecord -Encoding UTF8
            Wait-OwnedVersion $Record
            Assert-ModelTag $Record
            $Show = Invoke-OwnedRequest $Record 'show' 30 ('{"model":"' + $Model + '"}')
            if (@($Show.capabilities) -notcontains 'tools') { throw 'The pinned model does not advertise tool calling.' }
            $Warmup = '{"model":"' + $Model + '","stream":false,"format":"json","keep_alive":"10m","messages":[{"role":"user","content":"Return exactly the JSON object {\"ready\":true}."}],"options":{"num_gpu":0,"num_ctx":4096,"num_predict":32,"temperature":0}}'
            $Reply = Invoke-OwnedRequest $Record 'chat' 120 $Warmup
            $Content = $Reply.message.content | ConvertFrom-Json
            if ($Content.ready -isnot [bool] -or -not $Content.ready -or @($Content.PSObject.Properties).Count -ne 1) {
                throw 'The harmless CPU warm-up did not produce the expected JSON.'
            }
            $null = Test-ResidentCPU $Record -RequireResident
            Assert-OwnedListener $Record
            $Record.status = 'cpu_ready'
            $Record['size_vram'] = 0
            $Record['warmup_ready'] = $true
            $Record | ConvertTo-Json | Set-Content -LiteralPath $RunRecord -Encoding UTF8
            $Pending = Join-Path $CpuKit ('desktop_server_session.pending-' + [guid]::NewGuid().ToString('N') + '.json')
            $Record | ConvertTo-Json | Set-Content -LiteralPath $Pending -Encoding UTF8
            [IO.File]::Move($Pending, $Pointer)
            return $Record
        } catch {
            $StartupError = $_
            if ($null -ne $Record) {
                $Record.status = 'failed'
                $Record['error'] = $StartupError.Exception.Message
                try { $Record | ConvertTo-Json | Set-Content -LiteralPath $RunRecord -Encoding UTF8 }
                catch { Write-Warning ('Could not write the desktop session failure record in ' + $Run) }
                try {
                    Assert-OwnedProcess $Record
                    Stop-Process -InputObject $Process -Force -ErrorAction Stop
                } catch { Write-Warning ('Could not confirm or stop the newly started desktop process. Inspect ' + $Run) }
            }
            throw ('Desktop Ollama startup failed. Logs: ' + $Run + '. ' + $StartupError.Exception.Message)
        }
    }

    if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell for the desktop Ollama CPU helper.' }
    # The primary mutex also governs alternate slots and older v1.8 installs.
    $Mutex = [Threading.Mutex]::new($false, ('Global\AgentRFDesktopOllamaCPU-' + $PrimaryPort))
    $LockHeld = $false
    try {
        $Seconds = if ($CheckSessionOnly) { 2 } else { 45 }
        try { $LockHeld = $Mutex.WaitOne([TimeSpan]::FromSeconds($Seconds)) }
        catch [Threading.AbandonedMutexException] { $LockHeld = $true }
        if ($CheckSessionOnly) {
            $Action = 'deferred'
            if ($LockHeld) {
                Assert-KitManifest
                $Priority = @{ none=0; preserved=1; deferred=2; archived=3 }
                $Action = 'none'
                foreach ($Port in $Ports) {
                    $Endpoint = "http://127.0.0.1:$Port"
                    $Pointer = Get-SessionPointer $Port
                    $Slot = Get-DesktopSlot
                    if ($Priority[$Slot.action] -gt $Priority[$Action]) { $Action = $Slot.action }
                }
            }
            [pscustomobject]@{status='session_checked'; action=$Action; endpoint=$PrimaryEndpoint} | ConvertTo-Json -Compress
            return
        }

        if (-not $LockHeld) { throw 'Another desktop Ollama preparation is in progress. Retry after it finishes.' }
        Assert-KitFiles
        $PreviousProxy = [Net.WebRequest]::DefaultWebProxy
        try {
            [Net.WebRequest]::DefaultWebProxy = $null
            $Session = $null
            $FreePort = $null
            foreach ($Port in $Ports) {
                $Endpoint = "http://127.0.0.1:$Port"
                $Pointer = Get-SessionPointer $Port
                $Slot = Get-DesktopSlot
                if ($Slot.action -eq 'preserved') {
                    # Assert-Version validates the listener and PID before HTTP.
                    $Session = $Slot.record
                    Assert-Version $Session
                    Assert-ModelTag $Session
                    $Resident = Test-ResidentCPU $Session
                    Assert-OwnedListener $Session
                    break
                }
                if ($Slot.action -eq 'deferred' -or $null -ne $FreePort) { continue }
                if (@(Get-DesktopListeners).Count) {
                    if ($Port -eq $PrimaryPort) {
                        throw ('Port ' + $Port + ' is occupied by an unrecorded listener. No process was stopped.')
                    }
                    continue
                }
                if (Test-DesktopBind) { $FreePort = $Port }
            }
            if ($null -eq $Session) {
                if ($null -eq $FreePort) { throw 'No available private Ollama port. Existing sessions were left intact.' }
                $Port = $FreePort
                $Endpoint = "http://127.0.0.1:$Port"
                $Pointer = Get-SessionPointer $Port
                if (Test-Path -LiteralPath $Pointer) { throw 'A desktop session appeared during preparation. Retry.' }
                $Session = Start-DesktopSession
                $Resident = $true
            }
        } finally {
            [Net.WebRequest]::DefaultWebProxy = $PreviousProxy
        }
    } finally {
        if ($LockHeld) { $Mutex.ReleaseMutex() }
        $Mutex.Dispose()
    }
    [pscustomobject]@{status='cpu_ready'; endpoint=$Endpoint; model=$Model; pid=$Session.pid; size_vram=0; model_resident=$Resident} | ConvertTo-Json
}
