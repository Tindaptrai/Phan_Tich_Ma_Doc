[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $Archive,
    [Parameter(Mandatory)][string] $Manifest,
    [Parameter(Mandatory)][string] $DataRoot,
    [Parameter(Mandatory)][string] $Output,
    [string] $Python = (Join-Path $PSScriptRoot '..\.venv\Scripts\python.exe'),
    [ValidateRange(2, 20)][int] $Folds = 3
)

$ErrorActionPreference = 'Stop'

function Invoke-AgentRf {
    param([string[]] $CommandArgs)

    & $Python -m agent_rf @CommandArgs
    if ($LASTEXITCODE -ne 0) {
        throw "agent_rf $($CommandArgs[0]) exited with code $LASTEXITCODE"
    }
}

$inventory = Join-Path $Output 'archive_inventory.csv'
$split = Join-Path $Output 'e2_split.csv'
$features = Join-Path $Output 'dev_features.csv'
$evidence = Join-Path $Output 'dev_evidence.jsonl'
$model = Join-Path $Output 'rf.joblib'
$cv = Join-Path $Output 'dev_cv.json'

if ((Test-Path -LiteralPath $Output) -and @(Get-ChildItem -LiteralPath $Output -Force).Count) {
    throw 'Use a new or empty output directory for each development run.'
}

Invoke-AgentRf @('inventory-archive', '--archive', $Archive, '--output', $inventory)
Invoke-AgentRf @('split', '--manifest', $Manifest, '--output', $split)
Invoke-AgentRf @('extract', '--manifest', $Manifest, '--split', $split, '--data-root', $DataRoot,
    '--output', $features, '--evidence', $evidence)
Invoke-AgentRf @('train', '--features', $features, '--split', $split, '--output', $model)
Invoke-AgentRf @('cross-validate', '--features', $features, '--split', $split, '--folds', $Folds, '--output', $cv)

Write-Host "Development artifacts saved in $Output. Review the evidence and CV before freezing the model."
