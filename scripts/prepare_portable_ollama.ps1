# Windows PowerShell 5.1. Invoked in a fresh process by AgentRF Desktop.
# Do not reuse an existing Ollama app on 11434, change user settings or fetch models.
$ErrorActionPreference = 'Stop'
Import-Module Microsoft.PowerShell.Utility -Scope Local -ErrorAction Stop
Import-Module NetTCPIP -Scope Local -ErrorAction Stop
$Ports = @(11435, 21435, 31435)
$Model = 'qwen2.5:3b-instruct'
$ModelDigest = '357c53fb659c5076de1d65ccb0b397446227b71a42be9d1603d46168015c9e4b'
$Offline = Join-Path $env:USERPROFILE 'AgentRF_Offline'
$State = Join-Path $env:LOCALAPPDATA 'AgentRF\portable-cpu'
$Pointer = Join-Path $State 'session.json'

function Assert-LocalPath([string]$Path) {
    if ($Path -notmatch '^[a-z]:[\\/]' -or [IO.Path]::GetFullPath($Path) -ine $Path) {
        throw 'A local, absolute path without traversal is required.'
    }
    while ($Path) {
        $Attributes = [IO.File]::GetAttributes($Path)
        if ($Attributes -band [IO.FileAttributes]::ReparsePoint) { throw ('Redirected path: ' + $Path) }
        $Path = [IO.Path]::GetDirectoryName($Path)
    }
}

function Get-CpuRuntime {
    $Directory = Join-Path $Offline 'ollama_v0.40.17\cpu_runtime'
    $Portable = Join-Path $Directory 'ollama.exe'
    if (Test-Path -LiteralPath $Portable -PathType Leaf) {
        # Aggregate pin for the complete output of prepare_ollama_cpu_runtime.py.
        # UTF-8, ordinal sorted "lowercase/relative/path sha256" lines joined with LF.
        Assert-LocalPath $Directory
        $Pending = New-Object 'System.Collections.Generic.Stack[string]'
        $Pending.Push($Directory)
        $Lines = [Collections.Generic.List[string]]::new()
        while ($Pending.Count) {
            foreach ($Member in Get-ChildItem -LiteralPath $Pending.Pop() -Force) {
                if ($Member.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected portable runtime member.' }
                if ($Member.PSIsContainer) { $Pending.Push($Member.FullName); continue }
                $Name = $Member.FullName.Substring($Directory.Length + 1).Replace('\','/').ToLowerInvariant()
                $Hash = (Get-FileHash -LiteralPath $Member.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
                $Lines.Add($Name + ' ' + $Hash)
            }
        }
        $Lines.Sort([StringComparer]::Ordinal)
        $Sha = [Security.Cryptography.SHA256]::Create()
        try {
            $Bytes = [Text.Encoding]::UTF8.GetBytes(($Lines -join [char]10))
            $Tree = [BitConverter]::ToString($Sha.ComputeHash($Bytes)).Replace('-','')
        } finally { $Sha.Dispose() }
        if ($Tree -cne '78555C885CD8589260013E62F51B2A3B7EBA29247891A3A40420ABAA6ECA6A50') {
            throw 'Portable Ollama CPU runtime differs from the pinned release.'
        }
        return $Portable
    }
    $Installed = @(
        (Join-Path $env:LOCALAPPDATA 'Programs\Ollama\ollama.exe'),
        (Join-Path $env:ProgramFiles 'Ollama\ollama.exe')
    )
    foreach ($File in $Installed) {
        if (-not (Test-Path -LiteralPath $File -PathType Leaf)) { continue }
        Assert-LocalPath $File
        $Signature = Get-AuthenticodeSignature -LiteralPath $File
        if ($Signature.Status -eq 'Valid' -and
            $Signature.SignerCertificate.Subject -match '(?:^|,\s*)(?:CN|O)="?Ollama(?:,? (?:Inc\.?|LLC))?"?(?:,|$)') {
            return $File
        }
    }
    throw 'No trusted Ollama installation. Prepare the pinned runtime with scripts/prepare_ollama_cpu_runtime.py.'
}

function Get-QwenStore {
    $Locations = @(
        (Join-Path $Offline 'qwen25_3b_instruct\models'),
        $env:OLLAMA_MODELS,
        (Join-Path $env:USERPROFILE '.ollama\models')
    )
    foreach ($Location in $Locations) {
        if (-not $Location) { continue }
        if ($Location -notmatch '^[a-z]:[\\/]') { throw 'OLLAMA_MODELS must be an absolute local directory.' }
        $Store = [IO.Path]::GetFullPath($Location).TrimEnd('\')
        $Manifest = Join-Path $Store 'manifests\registry.ollama.ai\library\qwen2.5\3b-instruct'
        if (-not (Test-Path -LiteralPath $Manifest -PathType Leaf)) { continue }
        Assert-LocalPath $Manifest
        if ((Get-FileHash -LiteralPath $Manifest -Algorithm SHA256).Hash -ne $ModelDigest) {
            throw 'Unexpected Qwen model digest. Prepare the pinned store with scripts/download_ollama_model_offline.py.'
        }
        $Spec = Get-Content -LiteralPath $Manifest -Encoding UTF8 -Raw | ConvertFrom-Json
        foreach ($Part in (@($Spec.config) + @($Spec.layers))) {
            if ($Part.digest -cnotmatch '^sha256:([0-9a-f]{64})$') { throw 'Invalid model layer digest.' }
            $Expected = $Matches[1]
            $Blob = Join-Path $Store ('blobs\sha256-' + $Expected)
            Assert-LocalPath $Blob
            if ((Get-Item -LiteralPath $Blob).Length -ne $Part.size -or
                (Get-FileHash -LiteralPath $Blob -Algorithm SHA256).Hash -ne $Expected) {
                throw ('Ollama model blob changed: ' + $Expected)
            }
        }
        return $Store
    }
    throw 'Install qwen2.5:3b-instruct before analysis or prepare the pinned offline store.'
}

function Get-AgentListeners {
    # Avoid the localized no-match exception raised by -LocalPort on some Windows builds.
    Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object LocalPort -eq $Port
}

function Assert-AgentOwner($Session) {
    $Current = Get-Process -Id $Session.pid -ErrorAction Stop
    $Listeners = @(Get-AgentListeners)
    if ($Current.Path -ine $Executable -or $Current.StartTime.ToUniversalTime().Ticks -ne $Session.ticks -or
        $Listeners.Count -ne 1 -or $Listeners[0].LocalAddress -cne '127.0.0.1' -or
        $Listeners[0].OwningProcess -ne $Current.Id) {
        throw "AgentRF cannot verify the private Ollama listener at $Endpoint."
    }
}

function Invoke-AgentApi($Session, [string]$Route, [string]$Body) {
    Assert-AgentOwner $Session
    $Options = @{
        Uri=($Endpoint + '/api/' + $Route); Method='Get'; UseBasicParsing=$true
        TimeoutSec=10; MaximumRedirection=0; ErrorAction='Stop'
    }
    if ($Body) {
        $Options.Method='Post'
        $Options.ContentType='application/json'
        $Options.TimeoutSec=120
        $Options.Body=$Body
    }
    Invoke-RestMethod @Options
}

function Confirm-AgentCPU($Session) {
    $Tags = Invoke-AgentApi $Session 'tags'
    $Selected = @($Tags.models | Where-Object { $_.name -ceq $Model -and ($_.digest -replace '^sha256:', '') -ceq $ModelDigest })
    if ($Selected.Count -ne 1) { throw 'Missing pinned Qwen model in local Ollama.' }
    $Request = @{model=$Model; stream=$false; keep_alive='10m'; options=@{num_gpu=0; num_ctx=4096}} | ConvertTo-Json -Compress
    $Load = Invoke-AgentApi $Session 'generate' $Request
    if ($Load.done -isnot [bool] -or -not $Load.done) { throw 'Ollama CPU warm-up failed.' }
    $Resident = (Invoke-AgentApi $Session 'ps').models
    if ($Resident -isnot [array] -or $Resident.Count -ne 1 -or $Resident[0].name -cne $Model -or
        ($Resident[0].digest -replace '^sha256:', '') -cne $ModelDigest -or
        ($Resident[0].size_vram -isnot [int] -and $Resident[0].size_vram -isnot [long]) -or $Resident[0].size_vram -ne 0) {
        throw 'Could not confirm the pinned CPU-only Qwen model with size_vram=0.'
    }
    Assert-AgentOwner $Session
}

function Start-AgentOllama {
    if (-not [Environment]::Is64BitProcess) { throw 'Run the 64-bit version of PowerShell.' }
    $Executable = Get-CpuRuntime
    $Store = Get-QwenStore
    $ExeHash = (Get-FileHash -LiteralPath $Executable -Algorithm SHA256).Hash
    [void][IO.Directory]::CreateDirectory($State)
    Assert-LocalPath $State
    # Reuse only a session matching the exact process identity, runtime and store.
    $Session = $null
    if (Test-Path -LiteralPath $Pointer -PathType Leaf) {
        Assert-LocalPath $Pointer
        if ((Get-Item -LiteralPath $Pointer).Length -gt 4096) { throw 'Invalid Ollama session file.' }
        $Saved = Get-Content -LiteralPath $Pointer -Encoding UTF8 -Raw | ConvertFrom-Json
        $Port = if ($null -eq $Saved.port) { 11435 } else { $Saved.port }
        if (($Saved.pid -is [int] -or $Saved.pid -is [long]) -and $Saved.pid -gt 0 -and
            ($Port -is [int] -or $Port -is [long]) -and $Port -in $Ports -and
            $Saved.ticks -is [long] -and $Saved.exe -ieq $Executable -and
            $Saved.sha256 -ceq $ExeHash -and $Saved.store -ieq $Store) {
            $Endpoint = "http://127.0.0.1:$Port"
            $Existing = Get-Process -Id $Saved.pid -ErrorAction SilentlyContinue
            if ($Existing -and $Existing.StartTime.ToUniversalTime().Ticks -eq $Saved.ticks) {
                Assert-AgentOwner $Saved
                $Session = $Saved
            }
        }
    }
    if (-not $Session) {
        # A free-looking port may still belong to a Windows excluded range.
        $Port = $null
        foreach ($Candidate in $Ports) {
            $Probe = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $Candidate)
            try {
                $Probe.ExclusiveAddressUse = $true
                $Probe.Start()
                $Port = $Candidate
                break
            } catch [Net.Sockets.SocketException] {
                continue
            } finally { $Probe.Stop() }
        }
        if (-not $Port) { throw 'All private AgentRF loopback ports are busy or reserved (11435, 21435, 31435).' }
        $Endpoint = "http://127.0.0.1:$Port"
        $env:OLLAMA_HOST="127.0.0.1:$Port"
        $env:OLLAMA_MODELS=$Store
        $env:OLLAMA_NO_CLOUD='1'
        $env:OLLAMA_NOPRUNE='1'
        $env:OLLAMA_NUM_PARALLEL='1'
        $env:OLLAMA_MAX_LOADED_MODELS='1'
        $env:OLLAMA_CONTEXT_LENGTH='4096'
        $env:CUDA_VISIBLE_DEVICES='-1'
        $env:GGML_VK_VISIBLE_DEVICES='-1'
        $env:ROCR_VISIBLE_DEVICES='-1'
        $env:OLLAMA_ORIGINS=$null
        $Log = Join-Path $State ([guid]::NewGuid().ToString('N'))
        $Child = Start-Process -FilePath $Executable -ArgumentList 'serve' -WindowStyle Hidden -PassThru -WorkingDirectory (Split-Path -Parent $Executable) -RedirectStandardOutput ($Log+'.out.log') -RedirectStandardError ($Log+'.err.log')
        # Never stop a listener. Only the process just created can be cleaned up on failure.
        $null = $Child.Handle
        try {
            $Session = [pscustomobject]@{ port=$Port; pid=$Child.Id; ticks=$Child.StartTime.ToUniversalTime().Ticks; exe=$Executable; sha256=$ExeHash; store=$Store }
            $Deadline = [Diagnostics.Stopwatch]::StartNew()
            do {
                if ($Child.HasExited) { throw ('Ollama exited. See ' + $Log + '.err.log') }
                if (@(Get-AgentListeners).Count) { break }
                Start-Sleep -Milliseconds 500
            } while ($Deadline.Elapsed.TotalSeconds -lt 45)
            Assert-AgentOwner $Session
            $NewPointer = $Log+'.json'
            $Session | ConvertTo-Json -Compress | Set-Content -LiteralPath $NewPointer -Encoding UTF8
            if ([IO.File]::Exists($Pointer)) {
                Assert-LocalPath $Pointer
                [IO.File]::Replace($NewPointer, $Pointer, ($Log+'.previous.json'))
            } else { [IO.File]::Move($NewPointer, $Pointer) }
        } catch {
            if (-not $Child.HasExited) { $Child.Kill() }
            throw
        } finally { $Child.Dispose() }
    }
    Confirm-AgentCPU $Session
    [pscustomobject]@{status='cpu_ready'; endpoint=$Endpoint; model=$Model; pid=$Session.pid; size_vram=0; model_resident=$true} | ConvertTo-Json -Compress
}

$Lock = [Threading.Mutex]::new($false, 'Local\AgentRFPortableOllamaCPU11435')
$Held = $false
$Proxy = [Net.WebRequest]::DefaultWebProxy
try {
    try { $Held = $Lock.WaitOne([TimeSpan]::FromSeconds(45)) }
    catch [Threading.AbandonedMutexException] { $Held = $true }
    if (-not $Held) { throw 'Another AgentRF session is preparing Ollama. Retry when ready.' }
    [Net.WebRequest]::DefaultWebProxy = $null
    Start-AgentOllama
} finally {
    [Net.WebRequest]::DefaultWebProxy = $Proxy
    if ($Held) { $Lock.ReleaseMutex() }
    $Lock.Dispose()
}
