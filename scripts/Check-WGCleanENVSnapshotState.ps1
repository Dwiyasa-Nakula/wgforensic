param(
    [string]$VmName = 'WGCleanENV',
    [string]$SnapshotName = 'rehearsal-S1-01-post'
)

$ErrorActionPreference = 'Stop'
$vbox = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
$machineFile = Join-Path $env:USERPROFILE 'VirtualBox VMs\WGCleanENV\WGCleanENV.vbox'
$runDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'results\lifecycle-rehearsal\rehearsal-S1-01'
if (-not (Test-Path -LiteralPath $vbox -PathType Leaf) -or
    -not (Test-Path -LiteralPath $machineFile -PathType Leaf)) {
    throw 'VBoxManage or the WGCleanENV machine configuration is missing.'
}

# VBoxManage writes progress and errors to stderr, which Windows PowerShell can
# otherwise turn into a terminating NativeCommandError.
$priorPreference = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $output = @(& $vbox showvminfo $VmName --machinereadable 2>&1 |
        ForEach-Object { $_.ToString() })
    $exitCode = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $priorPreference
}

$machine = [xml](Get-Content -LiteralPath $machineFile -Raw -Encoding UTF8)
$snapshots = @($machine.SelectNodes('//*[local-name()="Snapshot"]') |
    ForEach-Object { [pscustomobject]@{ Name = $_.GetAttribute('name'); Uuid = $_.GetAttribute('uuid') } })
$named = @($snapshots | Where-Object { $_.Name -eq $SnapshotName })
$stateLine = @($output | Where-Object { $_ -match '^VMState=' } | Select-Object -First 1)
$sessionLine = @($output | Where-Object { $_ -match '^SessionState=' } | Select-Object -First 1)
$record = [ordered]@{
    checked_utc = (Get-Date).ToUniversalTime().ToString('o')
    vm_name = $VmName
    snapshot_name = $SnapshotName
    vboxmanage_exit_code = $exitCode
    vm_state_line = if ($stateLine.Count) { $stateLine[0] } else { $null }
    session_state_line = if ($sessionLine.Count) { $sessionLine[0] } else { $null }
    snapshot_in_machine_xml = ($named.Count -eq 1)
    snapshot_uuid = if ($named.Count -eq 1) { $named[0].Uuid } else { $null }
    machine_xml_modified_utc = (Get-Item -LiteralPath $machineFile).LastWriteTimeUtc.ToString('o')
    vboxmanage_output = $output
}
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
$recordPath = Join-Path $runDir "snapshot-state-$stamp.json"
$record | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $recordPath -Encoding UTF8
Write-Host "Snapshot state record: $recordPath"
Write-Host "VBoxManage exit: $exitCode"
Write-Host "VM state: $($record.vm_state_line)"
Write-Host "Session state: $($record.session_state_line)"
Write-Host "S1 snapshot in VM config: $($record.snapshot_in_machine_xml)"
if ($exitCode -ne 0) { exit 1 }
