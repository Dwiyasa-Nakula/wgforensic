[CmdletBinding(SupportsShouldProcess = $true)]
param()

$ErrorActionPreference = 'Stop'
$workspaceRoot = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
$prefix = $workspaceRoot.TrimEnd('\') + '\'
$logPath = Join-Path $workspaceRoot 'docs\storage-cleanup.json'
$cleanup = Get-Content -LiteralPath $logPath -Raw | ConvertFrom-Json
if ($cleanup.workspace -ne $workspaceRoot) { throw 'Cleanup manifest belongs to a different workspace.' }

# Exact allowlist: never enumerate evidence and infer which files to delete.
$allowlist = @(
    'vm-data/disk-images/ubuntu-offline-20261026-171338.vdi',
    'vm-data/disk-images/ubuntu-offline-20261026-171338-root-lv-v2.img',
    'vm-data/disk-images/ubuntu-offline-20261030-155319-root-lv.img',
    'vm-data/vmcore-20261029-190038/ubuntu-vmcore.elf',
    'vm-data/vmcore-20261030-222610/ubuntu-vmcore.elf',
    'vm-data/vmcore-20261030-222645/ubuntu-vmcore.elf'
)
$keep = @(
    'vm-data/disk-images/ubuntu-offline-20261030-155319.vdi',
    'vm-data/disk-images/ubuntu-offline-20261030-155319.manifest.json',
    'vm-data/vmcore-20261030-223841/ubuntu-vmcore.elf',
    'vm-data/vmcore-20261030-223841/manifest.json',
    'vm-data/wg-netlab-20261030-223825/traffic.pcap',
    'vm-data/wg-netlab-20261030-223825/ground-truth.json',
    'vm-data/wg-live-20261030-223905/manifest.json',
    'vm-data/disk-extract/ubuntu-offline-20261030-155319/tmp/wg-netlab-20261030-223825/traffic.pcap'
)
foreach ($relative in $keep) {
    if (-not (Test-Path -LiteralPath (Join-Path $workspaceRoot $relative) -PathType Leaf)) {
        throw "Newest evidence is missing; cleanup stopped: $relative"
    }
}
$diskManifest = Get-Content -LiteralPath (Join-Path $workspaceRoot $keep[1]) -Raw | ConvertFrom-Json
$coreManifest = Get-Content -LiteralPath (Join-Path $workspaceRoot $keep[3]) -Raw | ConvertFrom-Json
if ((Get-Item -LiteralPath (Join-Path $workspaceRoot $keep[0])).Length -ne $diskManifest.destination_length_bytes -or
    (Get-Item -LiteralPath (Join-Path $workspaceRoot $keep[2])).Length -ne $coreManifest.core_size_bytes) {
    throw 'Newest VDI or memory-core size differs from its manifest.'
}

# Validate every existing target before removing any file.
foreach ($relative in $allowlist) {
    $targetPath = [IO.Path]::GetFullPath((Join-Path $workspaceRoot $relative))
    if (-not $targetPath.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { throw "Outside workspace: $targetPath" }
    $record = @($cleanup.remove | Where-Object path -eq $relative)
    if ($record.Count -ne 1) { throw "Missing or duplicate cleanup record: $relative" }
    if (-not (Test-Path -LiteralPath $targetPath)) { continue }
    $item = Get-Item -LiteralPath $targetPath
    if ($item.PSIsContainer -or $item.Length -ne $record[0].logical_bytes) { throw "Unexpected or changed target: $targetPath" }
    $ancestor = $item
    while ($ancestor.FullName -ne $workspaceRoot) {
        if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse point in target path: $targetPath" }
        $ancestor = Get-Item -LiteralPath (Split-Path -Parent $ancestor.FullName)
    }
}

$drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($workspaceRoot))
$freeBefore = $drive.AvailableFreeSpace
foreach ($relative in $allowlist) {
    $targetPath = [IO.Path]::GetFullPath((Join-Path $workspaceRoot $relative))
    $record = $cleanup.remove | Where-Object path -eq $relative
    if (-not (Test-Path -LiteralPath $targetPath)) {
        if (-not $WhatIfPreference) { $record.status = 'absent' }
        continue
    }
    if ($PSCmdlet.ShouldProcess($targetPath, 'Delete older evidence or rebuildable working image')) {
        Remove-Item -LiteralPath $targetPath -Force -ErrorAction Stop
        $record.status = 'removed'
        $cleanup | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $logPath -Encoding UTF8
    }
}
if (-not $WhatIfPreference) {
    $cleanup | Add-Member -NotePropertyName completed_utc -NotePropertyValue ((Get-Date).ToUniversalTime().ToString('o')) -Force
    $cleanup | Add-Member -NotePropertyName free_bytes_after -NotePropertyValue $drive.AvailableFreeSpace -Force
    $cleanup | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $logPath -Encoding UTF8
    Write-Host ('Free space increased by approximately {0:N1} GiB.' -f (($drive.AvailableFreeSpace - $freeBefore) / 1GB))
    Write-Host 'Newest VDI, memory core, live evidence, PCAP, extracted files, manifests and reports preserved.'
    Write-Host "Cleanup log: $logPath"
}
