# Record the current formal client's effective logging configuration and disk discard
# capabilities before freezing the formal protocol. It restores that baseline and boots
# the client, then shuts it down normally; no new snapshot is taken.
param(
    [string]$VmName = 'WGCleanENV',
    [string]$VmHost = '192.168.56.10',
    [string]$VmUser = 'ubuntu',
    [string]$BaselineName = ''
)

$ErrorActionPreference = 'Stop'
$vbox = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
$projectRoot = Split-Path -Parent $PSScriptRoot
$v3RecordPath = Join-Path $projectRoot 'results\formal-preflight\baseline-v3.json'
$baselinePath = if (Test-Path -LiteralPath $v3RecordPath -PathType Leaf) {
    $v3RecordPath
} else {
    Join-Path $projectRoot 'results\lifecycle-rehearsal\ssh-baseline-v2.json'
}
$baseline = Get-Content -LiteralPath $baselinePath -Raw -Encoding UTF8 | ConvertFrom-Json
if (-not $BaselineName) { $BaselineName = $baseline.new_baseline_name }
if ($baseline.new_baseline_name -ne $BaselineName -or
    $baseline.new_baseline_uuid -notmatch '^[0-9a-fA-F-]{36}$' -or
    $baseline.client_wireguard_absent -ne $true) {
    throw 'The recorded baseline identity does not match this procedure.'
}
function Invoke-StudyNative {
    param([string]$Command, [string[]]$Arguments)
    $previousPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $output = @(& $Command @Arguments 2>&1 | ForEach-Object { $_.ToString() })
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousPreference
    }
    return [pscustomobject]@{ output = $output; exit_code = $exitCode }
}
function Get-StudyVmState {
    $info = Invoke-StudyNative -Command $vbox -Arguments @('showvminfo', $VmName, '--machinereadable')
    if ($info.exit_code -ne 0) { throw "Cannot inspect $VmName. $($info.output -join ' ')" }
    $line = @($info.output | Where-Object { $_ -match '^VMState=' } | Select-Object -First 1)
    if ($line.Count -ne 1) { throw 'VirtualBox did not report the client VM state.' }
    return ($line[0] -replace '^VMState="([^"]+)"$', '$1')
}
if ((Get-StudyVmState) -ne 'poweroff') { throw 'Shut down the client normally before this baseline check.' }
$snapshots = Invoke-StudyNative -Command $vbox -Arguments @('snapshot', $VmName, 'list', '--machinereadable')
if ($snapshots.exit_code -ne 0 -or
    -not ($snapshots.output -join "`n").Contains($baseline.new_baseline_uuid)) {
    throw 'The v2 snapshot is not registered; no restore was attempted.'
}
$outDir = Join-Path $projectRoot ('results\formal-preflight\baseline-logging-' + (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Path $outDir -ErrorAction Stop | Out-Null
$booted = $false
try {
    $restore = Invoke-StudyNative -Command $vbox -Arguments @('snapshot', $VmName, 'restore', $BaselineName)
    if ($restore.exit_code -ne 0) { throw "Baseline restore failed: $($restore.output -join ' ')" }
    $start = Invoke-StudyNative -Command $vbox -Arguments @('startvm', $VmName, '--type', 'gui')
    if ($start.exit_code -ne 0) { throw "Client boot failed: $($start.output -join ' ')" }
    $booted = $true
    $remote = "$VmUser@$VmHost"
    $ready = $false
    for ($attempt = 0; $attempt -lt 45; $attempt++) {
        $probe = Invoke-StudyNative -Command 'ssh' -Arguments @('-o', 'BatchMode=yes', '-o', 'ConnectTimeout=3', $remote, 'true')
        if ($probe.exit_code -eq 0) { $ready = $true; break }
        Start-Sleep -Seconds 2
    }
    if (-not $ready) { throw 'The client did not accept passwordless SSH within the boot window.' }
    $commands = [ordered]@{
        journald_config = 'systemd-analyze cat-config systemd/journald.conf'
        journal_dir = 'ls -ld /var/log/journal'
        journal_files = 'find /var/log/journal -maxdepth 2 -type f'
        journal_boots = 'journalctl --list-boots --no-pager'
        discard_capabilities = 'lsblk -D'
        root_mount = 'findmnt -no SOURCE,FSTYPE,OPTIONS /'
        systemd_version = 'systemd --version'
    }
    $records = [ordered]@{}
    foreach ($name in $commands.Keys) {
        $result = Invoke-StudyNative -Command 'ssh' -Arguments @('-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', $remote, $commands[$name])
        $file = Join-Path $outDir "$name.txt"
        $result.output | Set-Content -LiteralPath $file -Encoding UTF8
        $records[$name] = [ordered]@{
            command = $commands[$name]
            exit_code = $result.exit_code
            sha256 = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
            path = [System.IO.Path]::GetFileName($file)
        }
    }
    $configLines = Get-Content -LiteralPath (Join-Path $outDir 'journald_config.txt') -Encoding UTF8
    $activeStorage = @($configLines | Where-Object { $_ -match '^\s*Storage\s*=' })
    $journalFiles = @(Get-Content -LiteralPath (Join-Path $outDir 'journal_files.txt') -Encoding UTF8 |
        Where-Object { $_ -match '\.journal(~)?$' })
    $summaryPath = Join-Path $outDir 'summary.json'
    [ordered]@{
        created_utc = (Get-Date).ToUniversalTime().ToString('o')
        baseline_name = $BaselineName
        baseline_uuid = $baseline.new_baseline_uuid
        client_vm = $VmName
        guest_commands = $records
        active_storage_assignments = $activeStorage
        persistent_journal_file_count = $journalFiles.Count
        note = 'Read-only guest commands after restoring and booting the recorded baseline. No new snapshot. Guest boot writes are discarded by the next baseline restore.'
    } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $summaryPath -Encoding UTF8
    Write-Host "Baseline logging record: $summaryPath"
    Write-Host "Active Storage assignments: $($activeStorage.Count); persistent journal files: $($journalFiles.Count)"
    if (@($records.Values | Where-Object { $_.exit_code -ne 0 }).Count -gt 0) {
        Write-Warning 'One or more guest commands failed; inspect summary.json before freezing logging mode.'
    }
} finally {
    if ($booted -and (Get-StudyVmState) -eq 'running') {
        Write-Host 'Requesting normal client shutdown after baseline inspection.'
        $shutdown = Invoke-StudyNative -Command $vbox -Arguments @('controlvm', $VmName, 'acpipowerbutton')
        if ($shutdown.exit_code -ne 0) { throw 'Normal client shutdown request failed.' }
        $stopped = $false
        for ($attempt = 0; $attempt -lt 60; $attempt++) {
            if ((Get-StudyVmState) -eq 'poweroff') { $stopped = $true; break }
            Start-Sleep -Seconds 2
        }
        if (-not $stopped) { throw 'The client did not shut down normally; preserve its state for inspection.' }
    }
}
