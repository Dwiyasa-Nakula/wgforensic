[CmdletBinding(SupportsShouldProcess = $true)]
param()

$ErrorActionPreference = 'Stop'
$root = (Get-Item -LiteralPath (Split-Path -Parent $PSScriptRoot)).FullName
$archive = 'D:\Linux-WireGuard-Evidence-Delete-After-Semester'
$marker = Join-Path $archive 'DELETE-AFTER-SEMESTER.txt'
$recordPath = Join-Path $root 'docs/linux-evidence-archive.json'
$evidence = @(
    [pscustomobject]@{
        RelativePath = 'vm-data/disk-images/ubuntu-offline-20261030-155319.vdi'
        Bytes = 19760414720L
        Sha256 = 'd74fa2ed892b8cc60dc2acdb5ef3b09bf12044a181358fd8aa57db02716ee220'
    }
    [pscustomobject]@{
        RelativePath = 'vm-data/analysis-clones/WGCleanENV-S2-02-analysis/WGCleanENV-S2-02-analysis-disk1.vdi'
        Bytes = 8070889472L
        Sha256 = 'd9c1c6ccbfacd8c04c00f7363ed4c105543383bd168630d46c3594c781f0e21a'
    }
    [pscustomobject]@{
        RelativePath = 'vm-data/vmcore-20261030-223841/ubuntu-vmcore.elf'
        Bytes = 4317911596L
        Sha256 = '3d551e77a73d2e6473c900160d7e8ce2a40d999c8b5d3ea3cf2c7687487af362'
    }
)

function Assert-PathWithin($Path, $Boundary) {
    $full = [IO.Path]::GetFullPath($Path)
    $prefix = $Boundary.TrimEnd('\') + '\'
    if ($full -ne $Boundary -and -not $full.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Path is outside ${Boundary}: $full"
    }
    $entry = $full
    while ($true) {
        if (Test-Path -LiteralPath $entry) {
            $item = Get-Item -LiteralPath $entry -Force
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Reparse point in evidence path: $entry"
            }
        }
        if ($entry -eq $Boundary) { break }
        $entry = Split-Path -Parent $entry
    }
}

function Assert-Evidence($Path, $Expected) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer -or $item.Length -ne $Expected.Bytes) {
        throw "Evidence size does not match the recorded size: $Path"
    }
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ne $Expected.Sha256) {
        throw "Evidence SHA-256 does not match the recorded hash: $Path"
    }
}

Assert-PathWithin $archive 'D:\'
Assert-PathWithin $recordPath $root
$archiveDrive = [IO.DriveInfo]::new('D:\')
if (-not $archiveDrive.IsReady -or $archiveDrive.DriveFormat -ne 'NTFS') {
    throw 'The D: NTFS archive drive is unavailable.'
}

$markText = @'
Linux WireGuard forensic evidence

Review for deletion after the semester ends. Keep this folder while the report,
grading, or any evidence review still needs it. Delete only after the owner
approves. This is a manual reminder. No automatic deletion is scheduled.

Archive manifest: archive-manifest.json
'@
if (Test-Path -LiteralPath $archive) {
    Assert-PathWithin $marker $archive
    if (-not (Test-Path -LiteralPath $marker -PathType Leaf) -or
        (Get-Content -LiteralPath $marker -Raw).Trim() -ne $markText.Trim()) {
        throw "An unrelated destination already exists: $archive"
    }
}

$bytesNeeded = 0L
foreach ($entry in $evidence) {
    $source = Join-Path $root $entry.RelativePath
    $target = Join-Path $archive $entry.RelativePath
    Assert-PathWithin $source $root
    Assert-PathWithin $target $archive
    if (-not (Test-Path -LiteralPath $target -PathType Leaf)) {
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
            throw "Evidence is missing at both paths: $($entry.RelativePath)"
        }
        $bytesNeeded += $entry.Bytes
    }
    Write-Output "$source -> $target"
}
if ($archiveDrive.AvailableFreeSpace -lt $bytesNeeded) {
    throw 'D: does not have enough space for the archive copies.'
}
if (-not $PSCmdlet.ShouldProcess($archive, 'Copy and verify the three Linux evidence files')) { return }

if (-not (Test-Path -LiteralPath $archive)) {
    New-Item -Path $archive -ItemType Directory | Out-Null
    $acl = Get-Acl -LiteralPath $archive
    $acl.SetAccessRuleProtection($true, $false)
    $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    foreach ($identity in @($owner, $system)) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $identity, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'
        )
        $acl.SetAccessRule($rule)
    }
    Set-Acl -LiteralPath $archive -AclObject $acl
    Set-Content -LiteralPath $marker -Value $markText -Encoding UTF8
}

$archiveManifestPath = Join-Path $archive 'archive-manifest.json'
Assert-PathWithin $archiveManifestPath $archive
Assert-PathWithin (Join-Path $archive 'acquisition-records') $archive
foreach ($entry in $evidence) {
    $source = Join-Path $root $entry.RelativePath
    $target = Join-Path $archive $entry.RelativePath
    Write-Output "Verifying $($entry.RelativePath)"
    if (-not (Test-Path -LiteralPath $target -PathType Leaf)) {
        $parent = Split-Path -Parent $target
        New-Item -Path $parent -ItemType Directory -Force | Out-Null
        $temporary = Join-Path $parent ('.archive-copy-' + [guid]::NewGuid())
        try {
            [IO.File]::Copy($source, $temporary, $false)
            Assert-Evidence $temporary $entry
            [IO.File]::Move($temporary, $target)
        } finally {
            if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
        }
    } else {
        Assert-Evidence $target $entry
    }
}

foreach ($relative in @(
    'vm-data/disk-images/ubuntu-offline-20261030-155319.manifest.json',
    'results/lifecycle-rehearsal/rehearsal-S2-02/disk-clone-manifest.json',
    'vm-data/vmcore-20261030-223841/manifest.json'
)) {
    $sourceRecord = Join-Path $root $relative
    $archiveRecord = Join-Path (Join-Path $archive 'acquisition-records') $relative
    Assert-PathWithin $sourceRecord $root
    Assert-PathWithin $archiveRecord $archive
    New-Item -Path (Split-Path -Parent $archiveRecord) -ItemType Directory -Force | Out-Null
    if (-not (Test-Path -LiteralPath $archiveRecord)) { [IO.File]::Copy($sourceRecord, $archiveRecord, $false) }
    if ((Get-FileHash -LiteralPath $archiveRecord).Hash -ne (Get-FileHash -LiteralPath $sourceRecord).Hash) {
        throw "Archived acquisition record differs from the original: $archiveRecord"
    }
}

function Write-ArchiveRecord($CDrive) {
    $record = [ordered]@{
        recorded_utc = [DateTime]::UtcNow.ToString('o')
        archive = $archive
        retention_marker = $marker
        source_drive_free_bytes = $CDrive.AvailableFreeSpace
        files = @(foreach ($entry in $evidence) {
            $original = Join-Path $root $entry.RelativePath
            [ordered]@{
                original = $original
                archived = Join-Path $archive $entry.RelativePath
                size_bytes = $entry.Bytes
                verified_sha256 = $entry.Sha256
                original_present = [bool](Test-Path -LiteralPath $original -PathType Leaf)
            }
        })
    }
    $json = $record | ConvertTo-Json -Depth 5
    Set-Content -LiteralPath $archiveManifestPath -Value $json -Encoding UTF8
    Set-Content -LiteralPath $recordPath -Value $json -Encoding UTF8
}

$sourceDrive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($root))
Write-ArchiveRecord $sourceDrive
$remaining = @($evidence | Where-Object { Test-Path -LiteralPath (Join-Path $root $_.RelativePath) -PathType Leaf })
if ($remaining.Count) {
    $paths = @($remaining | ForEach-Object { Join-Path $root $_.RelativePath }) -join "`n"
    if (-not $PSCmdlet.ShouldContinue("Remove the following originals after all archive hashes matched?`n$paths", 'Confirm source removal')) {
        Write-Output 'Archive verified. The original files were retained.'
        return
    }
    foreach ($entry in $remaining) {
        $source = Join-Path $root $entry.RelativePath
        Assert-PathWithin $source $root
        Assert-Evidence $source $entry
    }
    try {
        foreach ($entry in $remaining) { Remove-Item -LiteralPath (Join-Path $root $entry.RelativePath) }
    } finally {
        Write-ArchiveRecord $sourceDrive
    }
}

Write-Output "Verified archive: $archive"
Write-Output ('Source drive free space: {0:N2} GiB' -f ($sourceDrive.AvailableFreeSpace / 1GB))
