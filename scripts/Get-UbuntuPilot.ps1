param(
    [Parameter(Mandatory)][string]$VmHost,
    [string]$VmUser = 'ubuntu',
    [string]$RunId = (Get-Date -Format 'yyyyMMdd-HHmmss'),
    [switch]$NetworkLab,
    [ValidateRange(0,600)][int]$HoldSeconds = 0,
    [switch]$CopyOnly,
    [string]$ExistingRun
)

$ErrorActionPreference = 'Stop'

if ($CopyOnly) {
    if ([string]::IsNullOrWhiteSpace($ExistingRun)) {
        throw 'CopyOnly requires -ExistingRun, for example: -ExistingRun 20261027-000106'
    }
    $RunId = $ExistingRun
}
if ($HoldSeconds -and -not $NetworkLab) { throw '-HoldSeconds requires -NetworkLab.' }

if ($RunId -notmatch '^[A-Za-z0-9_-]+$') {
    throw 'RunId may contain only letters, numbers, underscores, and hyphens.'
}
if ($VmHost -notmatch '^[A-Za-z0-9.-]+$' -or $VmUser -notmatch '^[A-Za-z0-9_-]+$') {
    throw 'VmHost or VmUser contains unexpected characters.'
}

$projectRoot = Split-Path -Parent $PSScriptRoot
$scriptName = if ($NetworkLab) { 'run-ubuntu-netlab.py' } else { 'export-ubuntu-pilot.py' }
$exporter = Join-Path $PSScriptRoot $scriptName
$destinationParent = if ($CopyOnly) {
    Join-Path $projectRoot 'vm-data\preserved'
} else {
    Join-Path $projectRoot 'vm-data'
}
$remote = '{0}@{1}' -f $VmUser, $VmHost
$prefix = if ($NetworkLab) { 'wg-netlab' } else { 'wg-pilot' }
$remoteScript = '/tmp/{0}-{1}.py' -f $prefix, $RunId
$remoteBundle = '/tmp/{0}-{1}' -f $prefix, $RunId
$destination = Join-Path $destinationParent ('{0}-{1}' -f $prefix, $RunId)

if (-not (Test-Path -LiteralPath $exporter -PathType Leaf)) {
    throw "Pilot exporter is missing: $exporter"
}
if (Test-Path -LiteralPath $destination) {
    throw "Pilot destination already exists: $destination"
}

New-Item -ItemType Directory -Path $destinationParent -Force | Out-Null

if ($CopyOnly) {
    $remoteExitCode = 0
} else {
    Write-Host "Copying $scriptName to $remote..."
    & scp $exporter ('{0}:{1}' -f $remote, $remoteScript)
    if ($LASTEXITCODE -ne 0) {
        throw 'SCP could not copy the pilot exporter.'
    }

    Write-Host 'Running the pilot in Ubuntu. SSH may request your VM password or sudo password.'
    $remoteCommand = 'sudo python3 {0} {1}' -f $remoteScript, $remoteBundle
    if ($HoldSeconds) { $remoteCommand += " --hold-seconds $HoldSeconds" }
    & ssh -tt $remote $remoteCommand
    $remoteExitCode = $LASTEXITCODE
}

Write-Host "Copying the pilot bundle to $destination..."
& scp -p -r ('{0}:{1}' -f $remote, $remoteBundle) $destinationParent
if ($LASTEXITCODE -ne 0) {
    throw 'SCP could not copy the pilot bundle.'
}

$manifestName = if ($NetworkLab) { 'ground-truth.json' } else { 'export-manifest.json' }
$manifest = Join-Path $destination $manifestName
if (-not (Test-Path -LiteralPath $manifest -PathType Leaf)) {
    throw "Export manifest is missing at $manifest"
}

if ($remoteExitCode -ne 0) {
    throw "The Ubuntu pilot failed; diagnostic files were copied to $destination"
}

Write-Host "Pilot bundle ready: $destination"
Write-Host 'Share this folder path with Codex so the pilot analysis can run.'
