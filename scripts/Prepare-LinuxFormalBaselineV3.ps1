# Derive a stable formal-study client baseline from the preserved SSH v2
# snapshot. Only the disposable WGCleanENV VM is changed.
param(
    [string]$VmName = 'WGCleanENV',
    [string]$VmHost = '192.168.56.10',
    [string]$VmUser = 'ubuntu',
    [string]$ParentSnapshot = 'baseline-pre-wireguard-v2',
    [string]$NewSnapshot = 'baseline-pre-wireguard-v3-frozen-apt'
)

$ErrorActionPreference = 'Stop'
foreach ($value in @($VmName, $VmHost, $VmUser, $ParentSnapshot, $NewSnapshot)) {
    if ($value -notmatch '^[A-Za-z0-9_.-]+$') { throw 'Unexpected VM, host, user or snapshot name.' }
}
$projectRoot = Split-Path -Parent $PSScriptRoot
$vbox = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
$v2Path = Join-Path $projectRoot 'results\lifecycle-rehearsal\ssh-baseline-v2.json'
$v3Path = Join-Path $projectRoot 'results\formal-preflight\baseline-v3.json'
$preflightPath = Join-Path $projectRoot 'results\formal-preflight\preflight-20261109-114954.json'
if (Test-Path -LiteralPath $v3Path) { throw 'The v3 baseline record already exists; inspect it before retrying.' }
$preflight = Get-Content -LiteralPath $preflightPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($preflight.ready_for_first_formal_run -ne $true -or
    $preflight.baseline_uuid -ne '23e94275-bdfb-444d-9df1-4dfe07e955db') {
    throw 'The recorded v2 host preflight did not pass; no VM state was changed.'
}
$v2 = Get-Content -LiteralPath $v2Path -Raw -Encoding UTF8 | ConvertFrom-Json
if ($v2.new_baseline_name -ne $ParentSnapshot -or
    $v2.new_baseline_uuid -ne '23e94275-bdfb-444d-9df1-4dfe07e955db' -or
    $v2.client_wireguard_absent -ne $true) {
    throw 'The v2 baseline identity or clean-client record is unexpected.'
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
    $result = Invoke-StudyNative -Command $vbox -Arguments @('showvminfo', $VmName, '--machinereadable')
    if ($result.exit_code -ne 0) { throw "Cannot inspect client VM: $($result.output -join ' ')" }
    $line = @($result.output | Where-Object { $_ -match '^VMState=' } | Select-Object -First 1)
    if ($line.Count -ne 1) { throw 'VirtualBox did not report VMState.' }
    return ($line[0] -replace '^VMState="([^"]+)"$', '$1')
}
function Wait-StudySsh {
    for ($attempt = 0; $attempt -lt 60; $attempt++) {
        $socket = New-Object System.Net.Sockets.TcpClient
        try {
            $pending = $socket.BeginConnect($VmHost, 22, $null, $null)
            if ($pending.AsyncWaitHandle.WaitOne(1000)) {
                $socket.EndConnect($pending)
                $remote = "$VmUser@$VmHost"
                $probe = Invoke-StudyNative -Command 'ssh' -Arguments @('-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5', $remote, 'true')
                if ($probe.exit_code -eq 0) { return }
            }
        } catch {
            # Client is still booting.
        } finally {
            $socket.Dispose()
        }
        Start-Sleep -Seconds 2
    }
    throw 'Client SSH port did not become reachable within the boot window.'
}
function Stop-StudyClientNormally {
    if ((Get-StudyVmState) -ne 'running') { throw 'The client is not running for normal shutdown.' }
    $shutdown = Invoke-StudyNative -Command $vbox -Arguments @('controlvm', $VmName, 'acpipowerbutton')
    if ($shutdown.exit_code -ne 0) { throw "Normal shutdown request failed: $($shutdown.output -join ' ')" }
    for ($attempt = 0; $attempt -lt 600; $attempt++) {
        if ((Get-StudyVmState) -eq 'poweroff') { return }
        if ($attempt -gt 0 -and $attempt % 15 -eq 0) {
            Write-Host "Waiting for the guest to complete normal shutdown ($($attempt * 2) seconds)."
        }
        Start-Sleep -Seconds 2
    }
    throw 'The client did not power off within twenty minutes; leave its state intact.'
}
if ((Get-StudyVmState) -ne 'poweroff') { throw 'Shut down the client normally before creating v3.' }
$snapshots = Invoke-StudyNative -Command $vbox -Arguments @('snapshot', $VmName, 'list', '--machinereadable')
if ($snapshots.exit_code -ne 0 -or
    -not ($snapshots.output -join "`n").Contains($v2.new_baseline_uuid) -or
    ($snapshots.output -join "`n").Contains($NewSnapshot)) {
    throw 'Required v2 snapshot missing, or the v3 snapshot already exists.'
}
$freeGiB = [math]::Round(([System.IO.DriveInfo]::new([System.IO.Path]::GetPathRoot($projectRoot))).AvailableFreeSpace / 1GB, 2)
if ($freeGiB -lt 30) { throw "Only $freeGiB GiB free; at least 30 GiB is required before creating v3." }
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
$outDir = Join-Path $projectRoot "results\formal-preflight\baseline-v3-$stamp"
New-Item -ItemType Directory -Path $outDir -ErrorAction Stop | Out-Null
$remote = "$VmUser@$VmHost"
$remoteScript = "/tmp/wg-study-freeze-$stamp.sh"
$scriptPath = Join-Path $PSScriptRoot 'Freeze-LinuxStudyAutoUpdates.sh'
$scriptHash = (Get-FileHash -LiteralPath $scriptPath -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host "Restoring $ParentSnapshot; the current unsnapshotted client state will be discarded."
$restore = Invoke-StudyNative -Command $vbox -Arguments @('snapshot', $VmName, 'restore', $ParentSnapshot)
if ($restore.exit_code -ne 0) { throw "v2 restore failed: $($restore.output -join ' ')" }
$start = Invoke-StudyNative -Command $vbox -Arguments @('startvm', $VmName, '--type', 'gui')
if ($start.exit_code -ne 0) { throw "Client boot failed: $($start.output -join ' ')" }
Wait-StudySsh
& scp $scriptPath "${remote}:$remoteScript"
if ($LASTEXITCODE -ne 0) { throw 'Could not copy the APT freeze script; client remains running.' }
$prepareRemote = "/tmp/wg-study-v3-prepare-$stamp.json"
Write-Host 'Disabling automatic APT actions; any update already running must finish before a snapshot.'
& ssh -tt $remote "sudo bash $remoteScript prepare $prepareRemote $stamp"
if ($LASTEXITCODE -ne 0) { throw 'APT freeze preparation failed; client remains running for inspection.' }
$prepareLocal = Join-Path $outDir 'prepare.json'
& scp -p "${remote}:$prepareRemote" $prepareLocal
if ($LASTEXITCODE -ne 0) { throw 'Could not copy the preparation record; client remains running.' }
$prepare = Get-Content -LiteralPath $prepareLocal -Raw -Encoding UTF8 | ConvertFrom-Json
if ($prepare.phase -ne 'prepare' -or $prepare.wireguard_tools_installed -ne $false -or
    $prepare.dpkg_audit.exit_code -ne 0 -or $prepare.dpkg_audit.stdout) {
    throw 'Preparation record is not a clean, non-WireGuard baseline; client remains running.'
}
Write-Host 'Requesting a normal shutdown and fresh boot so installed kernel and package state are measured after boot.'
Stop-StudyClientNormally
Start-Sleep -Seconds 10
$start = Invoke-StudyNative -Command $vbox -Arguments @('startvm', $VmName, '--type', 'gui')
if ($start.exit_code -ne 0) { throw "Post-freeze boot failed: $($start.output -join ' ')" }
Wait-StudySsh
& scp $scriptPath "${remote}:$remoteScript"
if ($LASTEXITCODE -ne 0) { throw 'Could not copy verification script after reboot; client remains running.' }
$verifyRemote = "/tmp/wg-study-v3-verify-$stamp.json"
& ssh -tt $remote "sudo bash $remoteScript verify $verifyRemote $stamp"
if ($LASTEXITCODE -ne 0) { throw 'Post-boot APT freeze verification failed; client remains running.' }
$verifyLocal = Join-Path $outDir 'verify.json'
& scp -p "${remote}:$verifyRemote" $verifyLocal
if ($LASTEXITCODE -ne 0) { throw 'Could not copy the verification record; client remains running.' }
$verify = Get-Content -LiteralPath $verifyLocal -Raw -Encoding UTF8 | ConvertFrom-Json
if ($verify.phase -ne 'verify' -or
    $verify.apt_freeze_sha256 -ne $prepare.apt_freeze_sha256 -or
    $verify.wireguard_tools_installed -ne $false -or
    $verify.dpkg_audit.exit_code -ne 0 -or $verify.dpkg_audit.stdout -or
    $verify.journald_cat_config.exit_code -ne 0 -or
    $verify.discard_capabilities.exit_code -ne 0) {
    throw 'Post-boot baseline does not match its APT freeze record; no snapshot taken.'
}
Write-Host 'Requesting normal shutdown before the new powered-off snapshot.'
Stop-StudyClientNormally
Start-Sleep -Seconds 10
$snapshot = Invoke-StudyNative -Command $vbox -Arguments @('snapshot', $VmName, 'take', $NewSnapshot)
$snapshotLog = Join-Path $outDir 'snapshot.txt'
$snapshot.output | Set-Content -LiteralPath $snapshotLog -Encoding UTF8
if ($snapshot.exit_code -ne 0) { throw "v3 snapshot failed; inspect $snapshotLog without restoring another snapshot." }
$snapshotText = $snapshot.output -join ' '
if ($snapshotText -notmatch 'Snapshot taken[.] UUID: ([0-9a-fA-F-]{36})') {
    throw "Snapshot UUID could not be parsed; inspect $snapshotLog before proceeding."
}
$uuid = $Matches[1]
[ordered]@{
    created_utc = (Get-Date).ToUniversalTime().ToString('o')
    parent_baseline_name = $ParentSnapshot
    parent_baseline_uuid = $v2.new_baseline_uuid
    new_baseline_name = $NewSnapshot
    new_baseline_uuid = $uuid
    client_vm = $VmName
    client_host = $VmHost
    client_wireguard_absent = $true
    client_shut_down_normally = $true
    automatic_apt_actions_disabled = $true
    freeze_script_sha256 = $scriptHash
    host_preflight_record = $preflightPath
    host_preflight_sha256 = (Get-FileHash -LiteralPath $preflightPath -Algorithm SHA256).Hash.ToLowerInvariant()
    free_gib_before = $freeGiB
    prepare_record = $prepareLocal
    verify_record = $verifyLocal
    snapshot_log = $snapshotLog
    note = 'v2 remains preserved. v3 disables automatic APT actions only on the disposable client; deliberate S0 wireguard-tools installation remains part of each positive run.'
} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $v3Path -Encoding UTF8
Write-Host "Formal baseline record: $v3Path"
Write-Host "New baseline snapshot: $NewSnapshot $uuid"
