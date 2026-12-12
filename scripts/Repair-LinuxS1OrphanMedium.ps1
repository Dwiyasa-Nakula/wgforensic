# Recover one interrupted, empty differencing child through VirtualBox's media
# registry. No VDI or VM configuration file is edited or deleted directly.
param([switch]$PreflightOnly)

$ErrorActionPreference = 'Stop'
$vbox = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
$machineFolder = Join-Path $env:USERPROFILE 'VirtualBox VMs\WGCleanENV'
$machineFile = Join-Path $machineFolder 'WGCleanENV.vbox'
$snapshotFolder = Join-Path $machineFolder 'Snapshots'
$parentUuid = '{d03daf67-172c-4f9e-9334-ab4c83d6418b}'
$childUuid = '{d4e61870-04dc-4341-b913-5c2e053aa86f}'
$parentFile = Join-Path $snapshotFolder "$parentUuid.vdi"
$childFile = Join-Path $snapshotFolder "$childUuid.vdi"
$runDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'results\lifecycle-rehearsal\rehearsal-S1-01'
$preserved = Join-Path $runDir 'disk-chain-preservation'
$expectedParentHash = 'f8b7fe5954bd2978fdcc1e152f7dada7c6c6165b0934acdfe5c54003e68abe9f'
$expectedChildHash = 'd5141e888a4c2c12f4bd1b33c146fe2e8cb2abf661222a0eed1fc57f44c6b0ab'

function Read-References {
    $document = [xml](Get-Content -LiteralPath $machineFile -Raw -Encoding UTF8)
    $current = $document.SelectSingleNode("/*[local-name()='VirtualBox']/*[local-name()='Machine']/*[local-name()='Hardware']//*[local-name()='StorageController' and @name='SATA']/*[local-name()='AttachedDevice']/*[local-name()='Image']")
    $registered = @($document.SelectNodes("//*[local-name()='HardDisk']") |
        Where-Object { $_.GetAttribute('uuid') -eq $childUuid })
    $attached = @($document.SelectNodes("//*[local-name()='Image']") |
        Where-Object { $_.GetAttribute('uuid') -eq $childUuid })
    $snapshot = @($document.SelectNodes("//*[local-name()='Snapshot']") |
        Where-Object { $_.GetAttribute('name') -eq 'rehearsal-S1-01-post' })
    return [pscustomobject]@{
        CurrentDisk = if ($null -ne $current) { $current.GetAttribute('uuid') } else { $null }
        ChildRegistered = $registered.Count
        ChildAttachments = $attached.Count
        S1Snapshots = $snapshot.Count
    }
}

foreach ($path in @($vbox, $machineFile, $parentFile, $childFile,
        (Join-Path $preserved "$parentUuid.vdi"),
        (Join-Path $preserved "$childUuid.vdi"))) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Required file missing: $path" }
}
if (@(Get-Process VirtualBoxVM -ErrorAction SilentlyContinue).Count -ne 0) {
    throw 'A VirtualBox guest process is still running. Shut down all guest VMs normally first.'
}
$before = Read-References
if ($before.CurrentDisk -ne $parentUuid -or $before.ChildRegistered -ne 1 -or
    $before.ChildAttachments -ne 0 -or $before.S1Snapshots -ne 0) {
    throw "Unexpected VM references. No repair attempted: $($before | ConvertTo-Json -Compress)"
}
foreach ($pair in @(
    @($parentFile, (Join-Path $preserved "$parentUuid.vdi"), $expectedParentHash),
    @($childFile, (Join-Path $preserved "$childUuid.vdi"), $expectedChildHash)
)) {
    foreach ($path in @($pair[0], $pair[1])) {
        $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($hash -ne $pair[2]) { throw "Preserved/source hash mismatch: $path" }
    }
}

$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
$metadataPath = Join-Path $runDir "vdi-chain-repair-preflight-$stamp.json"
& python (Join-Path $PSScriptRoot 'inspect_vdi_chain_metadata.py') $parentFile $childFile --output $metadataPath
if ($LASTEXITCODE -ne 0) { throw 'VDI metadata inspection failed.' }
$metadata = Get-Content -LiteralPath $metadataPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($metadata.Count -ne 2 -or
    $metadata[0].image_uuid -ne $parentUuid.Trim('{}') -or
    $metadata[1].image_uuid -ne $childUuid.Trim('{}') -or
    $metadata[1].parent_image_uuid -ne $metadata[0].image_uuid -or
    $metadata[1].parent_modify_uuid -ne $metadata[0].image_modify_uuid -or
    $metadata[1].empty_differencing_image -ne $true) {
    throw "The child is not confirmed empty and linked to the S1 parent. No repair attempted. $metadataPath"
}
if ($PreflightOnly) {
    Write-Host "Preflight passed; no VirtualBox changes made. $metadataPath"
    return
}

# Official VBoxManage closemedium without --delete deregisters the unattached
# child but leaves its VDI file on disk. The preserved copy is also retained.
$priorPreference = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $output = @(& $vbox closemedium disk $childFile 2>&1 |
        ForEach-Object { $_.ToString() })
    $exitCode = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $priorPreference
}
$logPath = Join-Path $runDir "orphan-medium-close-$stamp.txt"
$output | Set-Content -LiteralPath $logPath -Encoding UTF8
Write-Host "Media registry operation: $logPath (exit $exitCode)"
if ($exitCode -ne 0) {
    throw 'VirtualBox did not deregister the child. No snapshot attempted.'
}
if (-not (Test-Path -LiteralPath $childFile -PathType Leaf) -or
    (Get-FileHash -LiteralPath $childFile -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expectedChildHash) {
    throw 'Child VDI file changed or disappeared unexpectedly. Stop before taking a snapshot.'
}
$after = Read-References
if ($after.CurrentDisk -ne $parentUuid -or $after.ChildRegistered -ne 0 -or
    $after.ChildAttachments -ne 0 -or $after.S1Snapshots -ne 0) {
    throw "VirtualBox registration changed unexpectedly. No snapshot attempted: $($after | ConvertTo-Json -Compress)"
}
Write-Host 'Empty child deregistered; original VDI file and preserved copy remain.'
& (Join-Path $PSScriptRoot 'Complete-LinuxS1Checkpoint.ps1')
