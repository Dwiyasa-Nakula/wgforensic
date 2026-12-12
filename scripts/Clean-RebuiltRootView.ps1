[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
param()

$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
$prefix = $root.TrimEnd('\') + '\'
$relative = 'vm-data/disk-images/ubuntu-offline-20261030-155319-root-lv.img'
$target = [IO.Path]::GetFullPath((Join-Path $root $relative))
$log = Join-Path $root 'docs/storage-cleanup-20261104.json'

if (-not $target.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw "Cleanup target is outside the workspace: $target"
}
if (-not (Test-Path -LiteralPath $target -PathType Leaf)) {
    Write-Output "Working view already absent: $target"
    return
}
if (Test-Path -LiteralPath $log) {
    throw "Cleanup log already exists; refusing a second unrecorded deletion: $log"
}

$item = Get-Item -LiteralPath $target
if ($item.Length -ne 130992308224) {
    throw "Working view has an unexpected size: $($item.Length)"
}
$ancestor = $item
while (-not [string]::Equals($ancestor.FullName, $root, [StringComparison]::OrdinalIgnoreCase)) {
    if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Reparse point in cleanup target path: $($ancestor.FullName)"
    }
    $parent = Split-Path -Parent $ancestor.FullName
    if (-not $parent.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) -and
        -not [string]::Equals($parent, $root, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Cleanup target escaped the workspace: $parent"
    }
    $ancestor = Get-Item -LiteralPath $parent
}

$viewManifestPath = Join-Path $root 'vm-data/disk-images/ubuntu-offline-20261030-155319-root-lv.img.manifest.json'
$vdiPath = Join-Path $root 'vm-data/disk-images/ubuntu-offline-20261030-155319.vdi'
$vdiManifestPath = Join-Path $root 'vm-data/disk-images/ubuntu-offline-20261030-155319.manifest.json'
$corePath = Join-Path $root 'vm-data/vmcore-20261030-223841/ubuntu-vmcore.elf'
$coreManifestPath = Join-Path $root 'vm-data/vmcore-20261030-223841/manifest.json'
$viewManifest = Get-Content -LiteralPath $viewManifestPath -Raw | ConvertFrom-Json
$vdiManifest = Get-Content -LiteralPath $vdiManifestPath -Raw | ConvertFrom-Json
$coreManifest = Get-Content -LiteralPath $coreManifestPath -Raw | ConvertFrom-Json
if (-not [string]::Equals($viewManifest.derived_file, $target, [StringComparison]::OrdinalIgnoreCase) -or
    -not [string]::Equals($viewManifest.derived_from_vdi, $vdiPath, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Derived-view manifest points to different files'
}
if ((Get-Item -LiteralPath $vdiPath).Length -ne $vdiManifest.destination_length_bytes) {
    throw 'Retained VDI size differs from its acquisition manifest'
}
if ((Get-Item -LiteralPath $corePath).Length -ne $coreManifest.core_size_bytes) {
    throw 'Retained VM core size differs from its acquisition manifest'
}
foreach ($retained in @(
    'vm-data/wg-netlab-20261030-223825/traffic.pcap',
    'vm-data/wg-live-20261030-223905/manifest.json',
    'vm-data/recovered-secrets-20261030-223841/wireguard-static-private-keys.json',
    'results/native-validation-20261103-160254/e2fsck-read-only.txt',
    'results/unit-tests-20261104.log'
)) {
    if (-not (Test-Path -LiteralPath (Join-Path $root $retained) -PathType Leaf)) {
        throw "Retained evidence or result is missing: $retained"
    }
}

$drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($root))
$before = $drive.AvailableFreeSpace
if (-not $PSCmdlet.ShouldProcess($target, 'Delete rebuildable sparse root-LV view')) {
    return
}
Remove-Item -LiteralPath $target -Force -ErrorAction Stop
if (Test-Path -LiteralPath $target) {
    throw "Working view still exists after deletion: $target"
}
$after = $drive.AvailableFreeSpace
$record = [ordered]@{
    created_utc = (Get-Date).ToUniversalTime().ToString('o')
    workspace = $root
    action = 'Deleted regenerated sparse root-LV working view only'
    removed = $relative
    logical_bytes = [int64]$item.Length
    free_bytes_before = [int64]$before
    free_bytes_after = [int64]$after
    free_bytes_gained = [int64]($after - $before)
    rebuild_command = "python .\scripts\materialize_root_lv.py '.\vm-data\disk-images\ubuntu-offline-20261030-155319.vdi' '.\vm-data\disk-images\ubuntu-offline-20261030-155319-root-lv.img'"
    note = 'Retained source VDI, VM core, derivation manifest, selected extraction, native validation logs and current test log.'
}
$record | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $log -Encoding UTF8
Write-Output "Removed rebuildable working view: $target"
Write-Output ("Free space gained: {0:N2} GiB" -f (($after - $before) / 1GB))
Write-Output "Cleanup record: $log"
