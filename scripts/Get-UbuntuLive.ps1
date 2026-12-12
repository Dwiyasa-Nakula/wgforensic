param(
    [Parameter(Mandatory)][string]$VmHost,
    [string]$VmUser = 'ubuntu',
    [string]$RunId = (Get-Date -Format 'yyyyMMdd-HHmmss'),
    [switch]$CopyOnly,
    [string]$ExistingRun,
    [switch]$CaptureMemory,
    [string]$AvmlRemotePath = '/usr/local/bin/avml'
)

$ErrorActionPreference = 'Stop'
if ($CopyOnly) {
    if ([string]::IsNullOrWhiteSpace($ExistingRun)) { throw 'CopyOnly requires -ExistingRun.' }
    if ($CaptureMemory) { throw 'CopyOnly cannot start a memory capture.' }
    $RunId = $ExistingRun
}
if ($RunId -notmatch '^[A-Za-z0-9_-]+$' -or $VmHost -notmatch '^[A-Za-z0-9.-]+$' -or
    $VmUser -notmatch '^[A-Za-z0-9_-]+$') { throw 'Invalid run ID, host, or user.' }
if ($CaptureMemory -and $AvmlRemotePath -notmatch '^/[A-Za-z0-9_./-]+$') {
    throw 'AvmlRemotePath must be a simple absolute Linux path.'
}
$script = Join-Path $PSScriptRoot 'Collect-LinuxLive.sh'
$remote = "$VmUser@$VmHost"
$remoteScript = "/tmp/wg-live-$RunId.sh"
$remoteOutput = "/tmp/wg-live-$RunId"
$destinationParent = if ($CopyOnly) {
    Join-Path (Split-Path $PSScriptRoot -Parent) 'vm-data\preserved'
} else {
    Join-Path (Split-Path $PSScriptRoot -Parent) 'vm-data'
}
$destination = Join-Path $destinationParent "wg-live-$RunId"
if (Test-Path -LiteralPath $destination) { throw "Output already exists: $destination" }
New-Item -ItemType Directory -Path $destinationParent -Force | Out-Null
if ($CopyOnly) {
    $remoteExit = 0
} else {
    & scp $script "${remote}:$remoteScript"
    if ($LASTEXITCODE -ne 0) { throw 'Could not copy Linux live collector to VM.' }
    $remoteCommand = "sudo bash $remoteScript $remoteOutput"
    if ($CaptureMemory) { $remoteCommand += " $AvmlRemotePath" }
    & ssh -tt $remote $remoteCommand
    $remoteExit = $LASTEXITCODE
}
# The collector creates a root-owned, mode-700 bundle. Transfer ownership to
# the SSH account so scp can read it; file contents and modification times stay intact.
& ssh -tt $remote "sudo chown -R -- $VmUser $remoteOutput"
if ($LASTEXITCODE -ne 0) { throw "Could not grant $VmUser read access to $remoteOutput" }
& scp -p -r "${remote}:$remoteOutput" $destinationParent
if ($LASTEXITCODE -ne 0) { throw 'Could not copy live evidence bundle from VM.' }
$manifestPath = Join-Path $destination 'manifest.json'
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
    throw "Copied live bundle has no manifest: $manifestPath"
}
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
$root = [IO.Path]::GetFullPath($destination).TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
foreach ($record in $manifest.files) {
    $file = [IO.Path]::GetFullPath((Join-Path $destination $record.path))
    if (-not $file.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Unsafe manifest path: $($record.path)"
    }
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing copied file: $file" }
    $actual = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    if ($actual -ine $record.sha256) { throw "SHA-256 mismatch: $file" }
}
[pscustomobject]@{
    transferred_utc = (Get-Date).ToUniversalTime().ToString('o')
    source = "${remote}:$remoteOutput"
    destination = $destination
    remote_access_change = "sudo chown -R -- $VmUser $remoteOutput"
    metadata_effect = 'Remote ownership and ctime changed; contents and file modification times were preserved.'
    verified_file_hashes = @($manifest.files).Count
} | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $destination 'transfer.json') -Encoding UTF8
if ($remoteExit -ne 0) { throw "Live collection failed; inspect copied diagnostics at $destination" }
Write-Host "Live evidence: $destination (verified $(@($manifest.files).Count) file hashes)"
