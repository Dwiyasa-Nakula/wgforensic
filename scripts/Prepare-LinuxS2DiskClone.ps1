# Create a full, unregistered analysis clone of the completed S2 post snapshot.
# No source VM, snapshot, or disk is deleted or restored by this script.
param(
    [string]$VmName = 'WGCleanENV',
    [string]$SnapshotName = 'rehearsal-S2-02-post',
    [string]$ExpectedSnapshotUuid = 'fe82592e-ab4a-4ca5-ada1-bf78c2347150',
    [string]$CloneName = 'WGCleanENV-S2-02-analysis',
    [ValidateRange(10,1000)][int]$MinimumFreeGiB = 30
)

$ErrorActionPreference = 'Stop'
if ($VmName -notmatch '^[A-Za-z0-9_.-]+$' -or
    $SnapshotName -notmatch '^[A-Za-z0-9_.-]+$' -or
    $CloneName -notmatch '^[A-Za-z0-9_.-]+$' -or
    $ExpectedSnapshotUuid -notmatch '^[0-9a-fA-F-]{36}$') {
    throw 'Unexpected VM name, clone name, or snapshot UUID.'
}
$vbox = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
if (-not (Test-Path -LiteralPath $vbox -PathType Leaf)) { throw 'VBoxManage.exe was not found.' }
$projectRoot = Split-Path -Parent $PSScriptRoot
$rehearsal = Join-Path $projectRoot 'results\lifecycle-rehearsal\rehearsal-S2-02'
$verificationPath = Join-Path $rehearsal 'verification.json'
$verification = Get-Content -LiteralPath $verificationPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($verification.run_id -ne 'rehearsal-S2-02' -or
    $verification.all_checks_passed -ne $true -or
    $verification.post_snapshot_uuid -ne $ExpectedSnapshotUuid) {
    throw 'S2 verification does not match the expected post snapshot.'
}
$vmInfo = @(& $vbox showvminfo $VmName --machinereadable 2>&1)
if ($LASTEXITCODE -ne 0) { throw "Cannot inspect source VM: $vmInfo" }
$vmState = @($vmInfo | Where-Object { $_ -match '^VMState=' } | Select-Object -First 1)
if ($vmState.Count -ne 1 -or $vmState[0] -ne 'VMState="poweroff"') {
    throw "The source VM must be fully powered off: $vmState"
}
$snapshots = @(& $vbox snapshot $VmName list --machinereadable 2>&1)
if ($LASTEXITCODE -ne 0 -or ($snapshots -join "`n") -notmatch [regex]::Escape($ExpectedSnapshotUuid)) {
    throw 'The expected S2 post snapshot UUID is absent from the source VM.'
}
$snapshotInfo = @(& $vbox snapshot $VmName showvminfo $SnapshotName 2>&1)
if ($LASTEXITCODE -ne 0) { throw "Cannot inspect the named S2 post snapshot: $snapshotInfo" }

$baseFolder = Join-Path $projectRoot 'vm-data\analysis-clones'
$cloneDir = Join-Path $baseFolder $CloneName
$recordPath = Join-Path $rehearsal 'disk-clone-manifest.json'
if ((Test-Path -LiteralPath $cloneDir) -or (Test-Path -LiteralPath $recordPath)) {
    throw 'A clone folder or manifest already exists; inspect it before any retry.'
}
$driveName = [System.IO.Path]::GetPathRoot($baseFolder).TrimEnd('\').TrimEnd(':')
$drive = [System.IO.DriveInfo]::new($driveName)
if (-not $drive.IsReady) { throw "Clone target drive $driveName is not ready." }
$freeBytes = [int64]$drive.AvailableFreeSpace
$minimumBytes = [int64]$MinimumFreeGiB * 1GB
Write-Host "Free space before cloning: $([math]::Round($freeBytes / 1GB, 2)) GiB"
if ($freeBytes -lt $minimumBytes) {
    throw "Free space is below the $MinimumFreeGiB GiB clone threshold; no clone was started."
}
New-Item -ItemType Directory -Path $baseFolder -Force | Out-Null
$version = (& $vbox --version | Select-Object -First 1)
$arguments = @('clonevm', $VmName, "--snapshot=$SnapshotName", '--mode=machine', "--name=$CloneName", "--basefolder=$baseFolder")
Write-Host "Creating a full analysis clone of $SnapshotName at $cloneDir; this may take several minutes."
$priorPreference = $ErrorActionPreference
try {
    # VBoxManage writes normal progress to stderr under Windows PowerShell.
    $ErrorActionPreference = 'Continue'
    $cloneOutput = & $vbox @arguments 2>&1
    $cloneExit = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $priorPreference
}
$cloneLog = Join-Path $rehearsal 'disk-clone-vbox.txt'
$cloneOutput | Set-Content -LiteralPath $cloneLog -Encoding UTF8
if ($cloneExit -ne 0) {
    throw "Clone failed with exit code $cloneExit. Inspect $cloneLog and retain any partial clone folder for review."
}
if (-not (Test-Path -LiteralPath $cloneDir -PathType Container)) {
    throw 'VBoxManage reported success, but the expected clone folder is missing.'
}
$vboxFiles = @(Get-ChildItem -LiteralPath $cloneDir -Filter '*.vbox' -File -Recurse)
$vdiFiles = @(Get-ChildItem -LiteralPath $cloneDir -Filter '*.vdi' -File -Recurse)
if ($vboxFiles.Count -ne 1 -or $vdiFiles.Count -ne 1) {
    throw 'Expected one cloned VM configuration and one independent VDI; inspect the clone folder.'
}
$vdi = $vdiFiles[0]
$digest = (Get-FileHash -LiteralPath $vdi.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
$probeOutput = @(& python (Join-Path $PSScriptRoot 'inspect_vdi.py') $vdi.FullName 2>&1)
$probeExit = $LASTEXITCODE
$record = [ordered]@{
    created_utc = (Get-Date).ToUniversalTime().ToString('o')
    source_vm = $VmName
    source_snapshot_name = $SnapshotName
    source_snapshot_uuid = $ExpectedSnapshotUuid
    source_vm_state_at_start = 'poweroff'
    vbox_version = $version
    clone_mode = 'full, single named snapshot, unregistered'
    clone_folder = $cloneDir
    clone_vm_config = $vboxFiles[0].FullName
    clone_vdi = $vdi.FullName
    clone_vdi_bytes = $vdi.Length
    clone_vdi_sha256 = $digest
    free_bytes_before_clone = $freeBytes
    vdi_probe_exit_code = $probeExit
    vdi_probe_output = @($probeOutput | ForEach-Object { [string]$_ })
    vbox_clone_log = $cloneLog
}
$record | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $recordPath -Encoding UTF8
Write-Host "Disk clone manifest: $recordPath"
Write-Host "Clone VDI: $($vdi.FullName)"
Write-Host "SHA-256: $digest"
if ($probeExit -ne 0) { throw 'The cloned VDI failed the read-only structure probe; inspect the manifest.' }
