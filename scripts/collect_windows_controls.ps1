function Export-WindowsControls {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Draft,
        [Parameter(Mandatory)][string] $AuditDirectory
    )

    $ErrorActionPreference = 'Stop'
    Import-Module Microsoft.PowerShell.Utility -Scope Local -ErrorAction Stop
    if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell.' }
    $Draft = (Resolve-Path -LiteralPath $Draft).Path
    if (Test-Path -LiteralPath $AuditDirectory) { throw 'Use a new audit directory.' }
    $SeenHashes = New-Object 'System.Collections.Generic.HashSet[string]'
    $DraftRows = @(Import-Csv -LiteralPath $Draft)
    if ($DraftRows.Count -ne 60) { throw 'Expected the original 60-row course draft.' }
    foreach ($Row in $DraftRows) {
        if ($Row.sha256 -notmatch '^[0-9a-fA-F]{64}$') { throw 'Invalid SHA-256 in draft.' }
        if (-not $SeenHashes.Add($Row.sha256.ToLowerInvariant())) { throw 'Duplicate SHA-256 in draft.' }
    }
    New-Item -ItemType Directory -Path $AuditDirectory | Out-Null
    $System32 = [Environment]::SystemDirectory
    $WindowsRoot = Split-Path -Path $System32 -Parent
    $OS = Get-CimInstance -ClassName Win32_OperatingSystem
    $Collection = [ordered]@{
        windows_root = $WindowsRoot
        system32_root = $System32
        os_caption = [string]$OS.Caption
        os_version = [string]$OS.Version
        os_build = [string]$OS.BuildNumber
        collected_at_utc = [DateTime]::UtcNow.ToString('o')
        teacher_zip_original_user_confirmed = $true
        vm_no_suspected_exe_executed_user_confirmed = $true
    }
    $Selected = New-Object 'System.Collections.Generic.List[object]'
    $Audit = New-Object 'System.Collections.Generic.List[object]'
    $Candidates = @(Get-ChildItem -LiteralPath $System32 -Filter '*.exe' -File | Sort-Object Name)
    foreach ($Candidate in $Candidates) {
        if ($Selected.Count -eq 80) { break }
        Write-Progress -Activity 'Collecting Windows baseline' -Status ("{0}/80: {1}" -f $Selected.Count, $Candidate.Name)
        $Record = [ordered]@{
            source_path = $Candidate.FullName
            file_size = $Candidate.Length
            sha256 = ''
            signature_status = ''
            signer_subject = ''
            signer_thumbprint = ''
            decision = 'skipped'
            reason = ''
        }
        try {
            if (($Candidate.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                $Record.reason = 'reparse_point'
            } elseif ($Candidate.Length -le 0 -or $Candidate.Length -gt 20MB) {
                $Record.reason = 'outside_size_limit'
            } else {
                $BeforeHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $Candidate.FullName).Hash.ToLowerInvariant()
                $Record.sha256 = $BeforeHash
                if ($SeenHashes.Contains($BeforeHash)) {
                    $Record.reason = 'duplicate_registered_hash'
                } else {
                    $Signature = Get-AuthenticodeSignature -LiteralPath $Candidate.FullName
                    $Record.signature_status = [string]$Signature.Status
                    if ($null -ne $Signature.SignerCertificate) {
                        $Record.signer_subject = [string]$Signature.SignerCertificate.Subject
                        $Record.signer_thumbprint = [string]$Signature.SignerCertificate.Thumbprint
                    }
                    $AfterHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $Candidate.FullName).Hash.ToLowerInvariant()
                    if ($BeforeHash -ne $AfterHash) {
                        $Record.reason = 'changed_during_signature_check'
                    } elseif ($Record.signature_status -ne 'Valid') {
                        $Record.reason = 'signature_not_valid'
                    } elseif ($Record.signer_subject -notmatch '(?i)(?:^|,\s*)O=Microsoft Corporation(?:,|$)') {
                        $Record.reason = 'signer_not_microsoft'
                    } elseif ([string]::IsNullOrWhiteSpace($Record.signer_thumbprint)) {
                        $Record.reason = 'missing_signer_thumbprint'
                    } else {
                        [void]$SeenHashes.Add($BeforeHash)
                        $Record.decision = 'selected'
                        $Record.reason = 'valid_microsoft_signature_and_unique_hash'
                        $Selected.Add([pscustomobject]@{
                            source_path = $Candidate.FullName
                            file_size = (Get-Item -LiteralPath $Candidate.FullName).Length
                            sha256 = $BeforeHash
                            signature_status = $Record.signature_status
                            signer_subject = $Record.signer_subject
                            signer_thumbprint = $Record.signer_thumbprint
                        })
                        if ($Selected.Count % 10 -eq 0) { Write-Host ("Da chon {0}/80 EXE Windows." -f $Selected.Count) }
                    }
                }
            }
        } catch {
            $Record.reason = 'read_or_signature_error: ' + $_.Exception.Message
        }
        $Audit.Add([pscustomobject]$Record)
    }
    Write-Progress -Activity 'Collecting Windows baseline' -Completed
    $Audit.ToArray() | Export-Csv -LiteralPath (Join-Path $AuditDirectory 'windows_candidate_audit.csv') -NoTypeInformation -Encoding UTF8
    if ($Selected.Count -ne 80) {
        throw ("Only {0}/80 eligible Windows EXEs. Inspect windows_candidate_audit.csv; do not relax signature checks." -f $Selected.Count)
    }
    $Payload = [ordered]@{ collection = $Collection; files = @($Selected.ToArray()) }
    $Path = Join-Path $AuditDirectory 'windows_controls.json'
    $Payload | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $Path -Encoding UTF8
    Write-Output $Path
}
