# Restore VirtualBox's own immediately preceding VM configuration after an
# interrupted snapshot. The current configuration and disk chain are preserved
# in the S1 evidence folder. No VDI is moved, modified, or deleted.
param([switch]$PreflightOnly)

$ErrorActionPreference = 'Stop'
$machineFolder = Join-Path $env:USERPROFILE 'VirtualBox VMs\WGCleanENV'
$machineFile = Join-Path $machineFolder 'WGCleanENV.vbox'
$previousFile = Join-Path $machineFolder 'WGCleanENV.vbox-prev'
$snapshotFolder = Join-Path $machineFolder 'Snapshots'
$runDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'results\lifecycle-rehearsal\rehearsal-S1-01'
$preserved = Join-Path $runDir 'disk-chain-preservation'
$currentHash = '9ef028c8917fe9706bba6b207c564e0f2a8ad7102710ae5cfa0d3c87b2b11545'
$previousHash = 'd655f302aaa7a6879a69372e4f7a9d26a42054099ef823f1b710b09aa194c4a3'
$parentUuid = '{d03daf67-172c-4f9e-9334-ab4c83d6418b}'
$childUuid = '{d4e61870-04dc-4341-b913-5c2e053aa86f}'
$parentHash = 'f8b7fe5954bd2978fdcc1e152f7dada7c6c6165b0934acdfe5c54003e68abe9f'
$childHash = 'd5141e888a4c2c12f4bd1b33c146fe2e8cb2abf661222a0eed1fc57f44c6b0ab'
$checks = @(
    @($machineFile, $currentHash),
    @($previousFile, $previousHash),
    @((Join-Path $preserved 'WGCleanENV.vbox'), $currentHash),
    @((Join-Path $preserved 'WGCleanENV.vbox-prev'), $previousHash),
    @((Join-Path $snapshotFolder "$parentUuid.vdi"), $parentHash),
    @((Join-Path $snapshotFolder "$childUuid.vdi"), $childHash),
    @((Join-Path $preserved "$parentUuid.vdi"), $parentHash),
    @((Join-Path $preserved "$childUuid.vdi"), $childHash)
)
foreach ($pair in $checks) {
    if (-not (Test-Path -LiteralPath $pair[0] -PathType Leaf)) {
        throw "Required file is missing: $($pair[0])"
    }
    $actual = (Get-FileHash -LiteralPath $pair[0] -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $pair[1]) { throw "File hash changed: $($pair[0])" }
}

$before = [xml](Get-Content -LiteralPath $machineFile -Raw -Encoding UTF8)
$previous = [xml](Get-Content -LiteralPath $previousFile -Raw -Encoding UTF8)
$beforeChild = @($before.SelectNodes("//*[local-name()='HardDisk']") |
    Where-Object { $_.GetAttribute('uuid') -eq $childUuid })
$previousChild = @($previous.SelectNodes("//*[local-name()='HardDisk']") |
    Where-Object { $_.GetAttribute('uuid') -eq $childUuid })
$currentImagePath = "/*[local-name()='VirtualBox']/*[local-name()='Machine']/*[local-name()='Hardware']//*[local-name()='StorageController' and @name='SATA']/*[local-name()='AttachedDevice']/*[local-name()='Image']"
$beforeImage = $before.SelectSingleNode($currentImagePath)
$previousImage = $previous.SelectSingleNode($currentImagePath)
$previousSnapshots = @($previous.SelectNodes("//*[local-name()='Snapshot']") |
    Where-Object { $_.GetAttribute('name') -eq 'rehearsal-S1-01-post' })
if ($beforeChild.Count -ne 1 -or $previousChild.Count -ne 0 -or
    $null -eq $beforeImage -or $null -eq $previousImage -or
    $beforeImage.GetAttribute('uuid') -ne $parentUuid -or
    $previousImage.GetAttribute('uuid') -ne $parentUuid -or
    $previousSnapshots.Count -ne 0) {
    throw 'VM configuration no longer matches the preserved S1 snapshot failure.'
}

$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
$metadataPath = Join-Path $runDir "vdi-chain-config-restore-preflight-$stamp.json"
$parentFile = Join-Path $snapshotFolder "$parentUuid.vdi"
$childFile = Join-Path $snapshotFolder "$childUuid.vdi"
& python (Join-Path $PSScriptRoot 'inspect_vdi_chain_metadata.py') $parentFile $childFile --output $metadataPath
if ($LASTEXITCODE -ne 0) { throw 'VDI metadata inspection failed.' }
$metadata = Get-Content -LiteralPath $metadataPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($metadata.Count -ne 2 -or
    $metadata[1].empty_differencing_image -ne $true -or
    $metadata[1].parent_image_uuid -ne $metadata[0].image_uuid -or
    $metadata[1].parent_modify_uuid -ne $metadata[0].image_modify_uuid) {
    throw "The orphan child is no longer confirmed empty. No configuration restored. $metadataPath"
}
if ($PreflightOnly) {
    Write-Host "Configuration backup preflight passed; no VM files changed. $metadataPath"
    return
}

# VBoxSVC can rewrite .vbox from memory. Restore only while all VirtualBox
# Manager, VM, and VBoxSVC processes are gone.
$processes = @(Get-Process VBoxSVC,VirtualBox,VirtualBoxVM -ErrorAction SilentlyContinue)
if ($processes.Count) {
    $names = ($processes | ForEach-Object { "$($_.ProcessName):$($_.Id)" }) -join ', '
    throw "VirtualBox processes are still open ($names). Close them normally and retry."
}
Copy-Item -LiteralPath $previousFile -Destination $machineFile -Force
$restoredHash = (Get-FileHash -LiteralPath $machineFile -Algorithm SHA256).Hash.ToLowerInvariant()
if ($restoredHash -ne $previousHash) {
    throw 'Restored VM file hash differs from the preserved VirtualBox backup.'
}
if ((Get-FileHash -LiteralPath $childFile -Algorithm SHA256).Hash.ToLowerInvariant() -ne $childHash) {
    throw 'Child VDI changed unexpectedly after configuration restore.'
}
Write-Host 'VirtualBox backup restored byte-for-byte; all VDI files remain unchanged.'
& (Join-Path $PSScriptRoot 'Complete-LinuxS1Checkpoint.ps1')
