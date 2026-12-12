param(
    [string]$VmName = 'WGCleanENV',
    [string]$RunId = 'rehearsal-S1-01'
)

$ErrorActionPreference = 'Stop'
if ($VmName -ne 'WGCleanENV' -or $RunId -ne 'rehearsal-S1-01') {
    throw 'This recovery script is restricted to the preserved S1 rehearsal.'
}
$vbox = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
$machineFile = Join-Path $env:USERPROFILE 'VirtualBox VMs\WGCleanENV\WGCleanENV.vbox'
$runDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'results\lifecycle-rehearsal\rehearsal-S1-01'
$expectedDisk = '{d03daf67-172c-4f9e-9334-ab4c83d6418b}'
$snapshotName = "$RunId-post"
if (-not (Test-Path -LiteralPath $vbox -PathType Leaf) -or
    -not (Test-Path -LiteralPath $machineFile -PathType Leaf)) {
    throw 'VBoxManage or the preserved VM configuration is missing.'
}

function Read-Machine {
    $document = [xml](Get-Content -LiteralPath $machineFile -Raw -Encoding UTF8)
    $image = $document.SelectSingleNode("/*[local-name()='VirtualBox']/*[local-name()='Machine']/*[local-name()='Hardware']//*[local-name()='StorageController' and @name='SATA']/*[local-name()='AttachedDevice']/*[local-name()='Image']")
    if ($null -eq $image) { throw 'Cannot determine the active SATA disk from VM configuration.' }
    $snapshots = @($document.SelectNodes("//*[local-name()='Snapshot']") |
        Where-Object { $_.GetAttribute('name') -eq $snapshotName })
    return [pscustomobject]@{
        ActiveDisk = $image.GetAttribute('uuid')
        SnapshotCount = $snapshots.Count
        SnapshotUuid = if ($snapshots.Count -eq 1) { $snapshots[0].GetAttribute('uuid') } else { $null }
    }
}

$before = Read-Machine
if ($before.ActiveDisk -ne $expectedDisk) {
    throw "Active disk is $($before.ActiveDisk), expected $expectedDisk. Do not take a snapshot."
}
if ($before.SnapshotCount -gt 1) { throw 'Duplicate S1 snapshot names in VM configuration.' }

# A successful showvminfo both verifies registration and exercises the shared
# machine lock that failed after the interrupted snapshot.
$priorPreference = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $info = @(& $vbox showvminfo $VmName --machinereadable 2>&1 |
        ForEach-Object { $_.ToString() })
    $infoExit = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $priorPreference
}
if ($infoExit -ne 0) {
    throw "VM lock remains unavailable. No snapshot attempted. $($info -join ' ')"
}
$vmState = @($info | Where-Object { $_ -match '^VMState=' } | Select-Object -First 1)
$sessionState = @($info | Where-Object { $_ -match '^SessionState=' } | Select-Object -First 1)
if ($vmState.Count -ne 1 -or $vmState[0] -ne 'VMState="poweroff"') {
    throw "Client is not confirmed powered off. No snapshot attempted. $($vmState -join ' ')"
}
if ($sessionState.Count -and $sessionState[0] -notmatch '^SessionState="Unlocked"$') {
    throw "VirtualBox session is still locked. No snapshot attempted. $($sessionState -join ' ')"
}

if ($before.SnapshotCount -eq 0) {
    try {
        $ErrorActionPreference = 'Continue'
        $output = @(& $vbox snapshot $VmName take $snapshotName 2>&1 |
            ForEach-Object { $_.ToString() })
        $snapshotExit = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $priorPreference
    }
    $logPath = Join-Path $runDir 'post-snapshot-retry.txt'
    $output | Set-Content -LiteralPath $logPath -Encoding UTF8
    if ($snapshotExit -ne 0) {
        throw "Snapshot retry failed. Output saved to $logPath. Do not restore the baseline."
    }
}
$after = Read-Machine
if ($after.SnapshotCount -ne 1 -or -not $after.SnapshotUuid) {
    throw 'VirtualBox returned success but S1 snapshot is absent from VM configuration.'
}
Write-Host "S1 post snapshot: $snapshotName $($after.SnapshotUuid)"
$verification = Join-Path $runDir 'verification-after-recovery.json'
& python (Join-Path $PSScriptRoot 'verify_linux_rehearsal.py') $RunId --output $verification
if ($LASTEXITCODE -ne 0) {
    throw "S1 snapshot exists, but evidence verification failed: $verification"
}
Write-Host "S1 verification: $verification"
