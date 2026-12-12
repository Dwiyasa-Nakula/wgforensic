# Restore the SSH-enabled baseline and measure host/client/peer clock stability.
param(
    [string]$VmName = 'WGCleanENV',
    [string]$VmHost = '192.168.56.10',
    [string]$PeerHost = '192.168.56.20',
    [string]$VmUser = 'ubuntu',
    [string]$BaselineName = 'baseline-pre-wireguard-v2',
    [ValidateRange(30,600)][int]$SettleSeconds = 120,
    [ValidateRange(30,300)][int]$GapSeconds = 60,
    [ValidateRange(10,1000)][int]$MaxOffsetShiftMs = 100
)

$ErrorActionPreference = 'Stop'
$vbox = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
$projectRoot = Split-Path -Parent $PSScriptRoot
$baselineRecordPath = Join-Path $projectRoot 'results\lifecycle-rehearsal\ssh-baseline-v2.json'
$baselineRecord = Get-Content -LiteralPath $baselineRecordPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($baselineRecord.new_baseline_name -ne $BaselineName -or
    $baselineRecord.new_baseline_uuid -notmatch '^[0-9a-fA-F-]{36}$') {
    throw 'The SSH-enabled baseline record is missing or malformed.'
}
function Get-StudyVmState {
    $info = @(& $vbox showvminfo $VmName --machinereadable 2>&1)
    if ($LASTEXITCODE -ne 0) { throw "Cannot inspect client VM. $info" }
    $line = @($info | Where-Object { $_ -match '^VMState=' } | Select-Object -First 1)
    if ($line.Count -ne 1) { throw 'VMState is missing.' }
    return ($line[0] -replace '^VMState="([^"]+)"$', '$1')
}
function Wait-StudySsh {
    param([string]$Address)
    for ($attempt = 0; $attempt -lt 45; $attempt++) {
        $socket = New-Object System.Net.Sockets.TcpClient
        try {
            $pending = $socket.BeginConnect($Address, 22, $null, $null)
            if ($pending.AsyncWaitHandle.WaitOne(1000)) { $socket.EndConnect($pending); return }
        } catch {
            # The VM is still booting.
        } finally {
            $socket.Dispose()
        }
        Start-Sleep -Seconds 2
    }
    throw "SSH at $Address did not become reachable within about two minutes."
}
if ((Get-StudyVmState) -ne 'poweroff') { throw 'Shut down the client normally before the clock check.' }
$hostStatus = @(& w32tm /query /status 2>&1)
if ($LASTEXITCODE -ne 0) { throw "Windows Time is not reporting a synchronized status: $hostStatus" }
$hostStatusText = $hostStatus -join "`n"
$leapMatch = [regex]::Match($hostStatusText, '(?m)^Leap Indicator:\s*(\d+)')
$stratumMatch = [regex]::Match($hostStatusText, '(?m)^Stratum:\s*(\d+)')
$hostTimeSynchronized = ($leapMatch.Success -and $stratumMatch.Success -and
    [int]$leapMatch.Groups[1].Value -eq 0 -and
    [int]$stratumMatch.Groups[1].Value -ge 1 -and
    [int]$stratumMatch.Groups[1].Value -le 15)
if (-not $hostTimeSynchronized) {
    Write-Warning 'Windows Time reports an unsynchronized clock (leap indicator or stratum); relative samples will be recorded but formal timing readiness will be false.'
}
$hostSource = @(& w32tm /query /source 2>&1)
$hostSourceExit = $LASTEXITCODE
if ($hostSourceExit -ne 0) {
    Write-Warning "Windows Time source query returned $hostSourceExit; the status query succeeded, so clock sampling will continue."
}
$snapshotList = @(& $vbox snapshot $VmName list --machinereadable 2>&1)
if ($LASTEXITCODE -ne 0 -or ($snapshotList -join "`n") -notmatch [regex]::Escape($baselineRecord.new_baseline_uuid)) {
    throw 'The recorded v2 baseline snapshot is missing.'
}
$runId = 'clock-stability-' + (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
$outDir = Join-Path $projectRoot "results\lifecycle-rehearsal\$runId"
New-Item -ItemType Directory -Path $outDir -ErrorAction Stop | Out-Null
$hostStatus | Set-Content -LiteralPath (Join-Path $outDir 'host-w32tm-status.txt') -Encoding UTF8
$hostSource | Set-Content -LiteralPath (Join-Path $outDir 'host-w32tm-source.txt') -Encoding UTF8
$clockScript = Join-Path $PSScriptRoot 'measure_linux_study_clock_session.py'
$clientBooted = $false
try {
    Write-Host "Restoring $BaselineName and booting the client for a clock-only check."
    & $vbox snapshot $VmName restore $BaselineName
    if ($LASTEXITCODE -ne 0) { throw 'Restoring v2 baseline failed.' }
    & $vbox startvm $VmName --type gui
    if ($LASTEXITCODE -ne 0) { throw 'Starting the client failed.' }
    $clientBooted = $true
    Wait-StudySsh -Address $VmHost
    Wait-StudySsh -Address $PeerHost
    Write-Host "Letting the guest clocks settle for $SettleSeconds seconds."
    Start-Sleep -Seconds $SettleSeconds
    $paths = [ordered]@{
        client_first = Join-Path $outDir 'client-first.json'
        peer_first = Join-Path $outDir 'peer-first.json'
        client_second = Join-Path $outDir 'client-second.json'
        peer_second = Join-Path $outDir 'peer-second.json'
    }
    & python $clockScript --host $VmHost --user $VmUser --output $paths.client_first
    if ($LASTEXITCODE -ne 0) { throw 'First client clock sample failed.' }
    & python $clockScript --host $PeerHost --user $VmUser --output $paths.peer_first
    if ($LASTEXITCODE -ne 0) { throw 'First peer clock sample failed.' }
    Start-Sleep -Seconds $GapSeconds
    & python $clockScript --host $VmHost --user $VmUser --output $paths.client_second
    if ($LASTEXITCODE -ne 0) { throw 'Second client clock sample failed.' }
    & python $clockScript --host $PeerHost --user $VmUser --output $paths.peer_second
    if ($LASTEXITCODE -ne 0) { throw 'Second peer clock sample failed.' }
    $hostStatusAfter = @(& w32tm /query /status 2>&1)
    $hostStatusAfterExit = $LASTEXITCODE
    $hostStatusAfter | Set-Content -LiteralPath (Join-Path $outDir 'host-w32tm-status-after.txt') -Encoding UTF8
    $hostStatusAfterText = $hostStatusAfter -join "`n"
    $afterLeap = [regex]::Match($hostStatusAfterText, '(?m)^Leap Indicator:\s*(\d+)')
    $afterStratum = [regex]::Match($hostStatusAfterText, '(?m)^Stratum:\s*(\d+)')
    $hostTimeSynchronizedAfter = ($hostStatusAfterExit -eq 0 -and $afterLeap.Success -and
        $afterStratum.Success -and [int]$afterLeap.Groups[1].Value -eq 0 -and
        [int]$afterStratum.Groups[1].Value -ge 1 -and [int]$afterStratum.Groups[1].Value -le 15)
    $offsets = [ordered]@{}
    foreach ($label in $paths.Keys) {
        $data = Get-Content -LiteralPath $paths[$label] -Raw -Encoding UTF8 | ConvertFrom-Json
        $sample = $data.samples[[int]$data.shortest_round_trip_sample - 1]
        $offsets[$label] = [ordered]@{
            guest_minus_host_ms = [double]$sample.guest_minus_host_ms
            half_round_trip_bound_ms = [double]$sample.half_round_trip_bound_ms
            guest_utc = [string]$sample.guest_utc
        }
    }
    $clientShift = [math]::Abs($offsets.client_second.guest_minus_host_ms - $offsets.client_first.guest_minus_host_ms)
    $peerShift = [math]::Abs($offsets.peer_second.guest_minus_host_ms - $offsets.peer_first.guest_minus_host_ms)
    $ready = ($hostTimeSynchronized -and $hostTimeSynchronizedAfter -and
        $clientShift -le $MaxOffsetShiftMs -and $peerShift -le $MaxOffsetShiftMs -and
        $offsets.client_first.half_round_trip_bound_ms -le 50 -and
        $offsets.client_second.half_round_trip_bound_ms -le 50 -and
        $offsets.peer_first.half_round_trip_bound_ms -le 50 -and
        $offsets.peer_second.half_round_trip_bound_ms -le 50)
    $summaryPath = Join-Path $outDir 'clock-stability-summary.json'
    [ordered]@{
        created_utc = (Get-Date).ToUniversalTime().ToString('o')
        baseline_name = $BaselineName
        baseline_uuid = $baselineRecord.new_baseline_uuid
        host_time_synchronized = $hostTimeSynchronized
        host_time_synchronized_after = $hostTimeSynchronizedAfter
        host_time_source_query_exit_code = $hostSourceExit
        settle_seconds = $SettleSeconds
        gap_seconds = $GapSeconds
        maximum_offset_shift_ms = $MaxOffsetShiftMs
        offsets = $offsets
        client_offset_shift_ms = $clientShift
        peer_offset_shift_ms = $peerShift
        ready_for_formal_timing = $ready
        note = 'This short check is a readiness gate, not a bound on all future clock drift; repeat before and after each formal run.'
    } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $summaryPath -Encoding UTF8
    Write-Host "Clock stability record: $summaryPath"
    Write-Host "Client shift: $clientShift ms; peer shift: $peerShift ms; ready: $ready"
} finally {
    if ($clientBooted -and (Get-StudyVmState) -eq 'running') {
        Write-Host 'Requesting normal client shutdown after the clock check.'
        & $vbox controlvm $VmName acpipowerbutton
        if ($LASTEXITCODE -ne 0) { throw 'Normal client shutdown request failed.' }
        $poweredOff = $false
        for ($attempt = 0; $attempt -lt 60; $attempt++) {
            if ((Get-StudyVmState) -eq 'poweroff') { $poweredOff = $true; break }
            Start-Sleep -Seconds 2
        }
        if (-not $poweredOff) { throw 'Client did not power off normally after the clock check.' }
    }
}
