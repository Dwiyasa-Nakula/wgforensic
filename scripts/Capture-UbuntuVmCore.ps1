param(
    [string]$VmId = '9f2b8c35-8181-436c-bc92-57893c82a5b2',
    [string]$VBoxManage = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe',
    [string]$OutputDirectory = (Join-Path (Split-Path $PSScriptRoot -Parent) ('vm-data\vmcore-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))),
    [ValidatePattern('^[A-Za-z0-9_-]+\.elf$')]
    [string]$CoreFileName = 'ubuntu-vmcore.elf'
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $VBoxManage -PathType Leaf)) { throw "VBoxManage not found: $VBoxManage" }
if (Test-Path -LiteralPath $OutputDirectory) { throw "Output already exists: $OutputDirectory" }
$info = & $VBoxManage showvminfo $VmId --machinereadable 2>&1
if ($LASTEXITCODE -ne 0) { throw "VirtualBox cannot find VM $VmId in this Windows account: $info" }
$state = @($info | Where-Object { $_ -match '^VMState=' }) | Select-Object -First 1
if ($state -ne 'VMState="running"') { throw "VM must be running for memory capture; current $state" }
$memoryLine = @($info | Where-Object { $_ -match '^memory=' }) | Select-Object -First 1
$ramMiB = if ($memoryLine -match '^memory=(\d+)') { [long]$Matches[1] } else { $null }
$out = [IO.Path]::GetFullPath($OutputDirectory)
$drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($out))
if ($ramMiB -and $drive.AvailableFreeSpace -lt ($ramMiB * 1MB + 2GB)) {
    throw 'Insufficient free space for guest RAM plus 2 GiB margin.'
}
New-Item -ItemType Directory -Path $out | Out-Null
$core = Join-Path $out $CoreFileName
$started = (Get-Date).ToUniversalTime().ToString('o')
& $VBoxManage debugvm $VmId dumpvmcore "--filename=$core"
$exitCode = $LASTEXITCODE
$completed = (Get-Date).ToUniversalTime().ToString('o')
$status = if ($exitCode -eq 0 -and (Test-Path -LiteralPath $core) -and (Get-Item -LiteralPath $core).Length -gt 0) { 'complete' } else { 'failed' }
$hash = if ($status -eq 'complete') { (Get-FileHash -LiteralPath $core -Algorithm SHA256).Hash.ToLowerInvariant() } else { $null }
[pscustomobject]@{
    acquisition_type = 'virtualbox_running_vm_elf_core'
    vm_id = $VmId
    vm_state_before = $state
    guest_ram_mib = $ramMiB
    started_utc = $started
    completed_utc = $completed
    status = $status
    vboxmanage_version = (& $VBoxManage --version)
    core_path = $core
    core_size_bytes = $(if (Test-Path -LiteralPath $core) { (Get-Item -LiteralPath $core).Length } else { $null })
    core_sha256 = $hash
    note = 'VirtualBox ELF VM core; host-side capture of a running guest, not an AVML LiME or WinPmem raw image.'
} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $out 'manifest.json') -Encoding utf8
if ($status -ne 'complete') { throw "VM core capture failed (exit $exitCode); inspect $out" }
Write-Host "VM memory core: $core"
Write-Host "SHA-256: $hash"
