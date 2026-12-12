param(
    [string]$VmName = 'WGCleanENV',
    [string]$VmHost = '192.168.56.10',
    [string]$VmUser = 'ubuntu',
    [string]$BaselineSnapshot = 'baseline-pre-wireguard-v1',
    [string]$RunId = 'rehearsal-N1-01',
    [string]$StimulusDestination = '192.168.56.1',
    [ValidateRange(30,600)][int]$ObserveSeconds = 60
)

$ErrorActionPreference = 'Stop'
if ($RunId -notmatch '^(rehearsal|linux)-N1-[0-9]{2,}$' -or
    $VmName -notmatch '^[A-Za-z0-9_.-]+$' -or
    $VmHost -notmatch '^[A-Za-z0-9.-]+$' -or
    $VmUser -notmatch '^[A-Za-z0-9_-]+$') {
    throw 'Invalid run ID, VM name, host, or user.'
}
if ($StimulusDestination -notmatch '^\d{1,3}(\.\d{1,3}){3}$') {
    throw 'StimulusDestination must be an IPv4 address.'
}
$vbox = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
$projectRoot = Split-Path -Parent $PSScriptRoot
$studyFolder = if ($RunId.StartsWith('linux-')) { 'lifecycle-study' } else { 'lifecycle-rehearsal' }
$runDir = Join-Path $projectRoot "results\$studyFolder\$RunId"
$liveDir = Join-Path $projectRoot "vm-data\wg-live-$RunId"
$exportDir = Join-Path $projectRoot "vm-data\wg-pilot-$RunId"
foreach ($path in @($runDir, $liveDir, $exportDir)) {
    if (Test-Path -LiteralPath $path) { throw "Existing output would be reused: $path" }
}

function Get-StudyVmState {
    $info = & $vbox showvminfo $VmName --machinereadable 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "Cannot inspect $VmName. Run from the Windows account that owns VirtualBox. $info"
    }
    $line = @($info | Where-Object { $_ -match '^VMState=' } | Select-Object -First 1)
    if ($line.Count -ne 1) { throw 'VBoxManage did not report VMState.' }
    return ($line[0] -replace '^VMState="([^"]+)"$', '$1')
}

function Wait-StudySsh {
    param([string]$Address)
    for ($attempt = 0; $attempt -lt 45; $attempt++) {
        $socket = New-Object System.Net.Sockets.TcpClient
        try {
            $pending = $socket.BeginConnect($Address, 22, $null, $null)
            if ($pending.AsyncWaitHandle.WaitOne(1000)) {
                $socket.EndConnect($pending)
                return
            }
        } catch {
            # The guest is still booting.
        } finally {
            $socket.Dispose()
        }
        Start-Sleep -Seconds 2
    }
    throw "SSH port 22 at $Address did not become reachable within about two minutes."
}

if ((Get-StudyVmState) -ne 'poweroff') {
    throw 'Shut down the client normally before this runner restores the baseline.'
}
$clockScript = Join-Path $PSScriptRoot 'measure_linux_study_clock_session.py'
$captureScript = Join-Path $PSScriptRoot 'Invoke-LinuxRehearsalCapture.ps1'
$liveScript = Join-Path $PSScriptRoot 'Get-UbuntuLive.ps1'
$pilotScript = Join-Path $PSScriptRoot 'Get-UbuntuPilot.ps1'
Write-Host "Restoring $BaselineSnapshot, then booting $VmName for $RunId."
& $vbox snapshot $VmName restore $BaselineSnapshot
if ($LASTEXITCODE -ne 0) { throw 'Baseline restore failed; no rehearsal was started.' }
& $vbox startvm $VmName --type gui
if ($LASTEXITCODE -ne 0) { throw 'VM start failed; no rehearsal was started.' }
Wait-StudySsh -Address $VmHost
if ($RunId.StartsWith('linux-')) {
    Write-Host 'Allowing 120 seconds for the restored guest clock and services to settle.'
    Start-Sleep -Seconds 120
}

$captureStarted = $false
try {
    & $captureScript -Phase Start -Scenario N1 -RunId $RunId -VmName $VmName
    if ($LASTEXITCODE -ne 0) { throw 'NIC capture helper failed to start.' }
    $captureStarted = $true
    $clockBefore = Join-Path $runDir 'clock-before.json'
    & python $clockScript --host $VmHost --user $VmUser --output $clockBefore
    if ($LASTEXITCODE -ne 0) { throw 'Pre-observation clock measurement failed.' }
    $stimulusScript = Join-Path $PSScriptRoot 'send_nonwg_udp.py'
    $remote = "$VmUser@$VmHost"
    $remoteStimulus = "/tmp/wg-n1-stimulus-$RunId.py"
    $stimulusHash = (Get-FileHash -LiteralPath $stimulusScript -Algorithm SHA256).Hash.ToLowerInvariant()
    & scp $stimulusScript "${remote}:$remoteStimulus"
    if ($LASTEXITCODE -ne 0) { throw 'Could not copy the N1 UDP stimulus.' }
    $observationStart = (Get-Date).ToUniversalTime().ToString('o')
    $stimulusJson = & ssh $remote "python3 $remoteStimulus --destination $StimulusDestination"
    if ($LASTEXITCODE -ne 0) { throw 'N1 UDP stimulus failed.' }
    $stimulus = $stimulusJson | ConvertFrom-Json
    if ($stimulus.expected_wireguard -ne $false -or $stimulus.payload_bytes -ne 22) {
        throw 'N1 stimulus output did not match the expected payload.'
    }
    $stimulus | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $runDir 'stimulus.json') -Encoding UTF8
    Write-Host "N1 unrelated UDP sent to ${StimulusDestination}:51820; observing for $ObserveSeconds seconds."
    Start-Sleep -Seconds $ObserveSeconds
    $observationEnd = (Get-Date).ToUniversalTime().ToString('o')
    & $liveScript -VmHost $VmHost -VmUser $VmUser -RunId $RunId
    if ($LASTEXITCODE -ne 0) { throw 'Client live collection failed.' }
    & $pilotScript -VmHost $VmHost -VmUser $VmUser -RunId $RunId
    if ($LASTEXITCODE -ne 0) { throw 'Sanitized client export failed.' }
    $clockAfter = Join-Path $runDir 'clock-after.json'
    & python $clockScript --host $VmHost --user $VmUser --output $clockAfter
    if ($LASTEXITCODE -ne 0) { throw 'Post-observation clock measurement failed.' }
    & $captureScript -Phase Stop -Scenario N1 -RunId $RunId -VmName $VmName
    if ($LASTEXITCODE -ne 0) { throw 'NIC capture helper failed to stop.' }
    $captureStarted = $false
    Add-Content -LiteralPath (Join-Path $runDir 'run-notes.md') -Encoding UTF8 -Value @(
        ""
        "- Observation start UTC: $observationStart"
        "- Observation end UTC: $observationEnd"
        "- UDP stimulus SHA-256 (source script): $stimulusHash"
        "- UDP stimulus record: $(Join-Path $runDir 'stimulus.json')"
        "- Live evidence: $liveDir"
        "- Sanitized client export: $exportDir"
        "- Clock before: $clockBefore"
        "- Clock after: $clockAfter"
    )
    Write-Host 'Requesting a normal ACPI shutdown before the post-run snapshot.'
    & $vbox controlvm $VmName acpipowerbutton
    if ($LASTEXITCODE -ne 0) { throw 'ACPI shutdown request failed; leave the VM state intact.' }
    $poweredOff = $false
    for ($attempt = 0; $attempt -lt 60; $attempt++) {
        if ((Get-StudyVmState) -eq 'poweroff') { $poweredOff = $true; break }
        Start-Sleep -Seconds 2
    }
    if (-not $poweredOff) { throw 'Guest did not power off within two minutes; do not force it down.' }
    Start-Sleep -Seconds 10  # Wait for the VirtualBox GUI to release its shutdown lock.
    # VBoxManage prints normal snapshot progress on stderr. Windows PowerShell
    # turns redirected native stderr into error records when preference is Stop.
    $priorPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $snapshotOutput = & $vbox snapshot $VmName take "$RunId-post" 2>&1
        $snapshotExitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $priorPreference
    }
    $snapshotOutput | Set-Content -LiteralPath (Join-Path $runDir 'post-snapshot.txt') -Encoding UTF8
    if ($snapshotExitCode -ne 0) { throw 'Post-run snapshot failed; inspect post-snapshot.txt.' }
    Write-Host "N1 collection and post snapshot complete: $runDir"
    if (-not $RunId.StartsWith('linux-')) { Write-Host 'Review all evidence and the post snapshot before starting S0.' }
} catch {
    $message = $_.Exception.Message
    if (Test-Path -LiteralPath $runDir) {
        Add-Content -LiteralPath (Join-Path $runDir 'run-notes.md') -Encoding UTF8 -Value @(
            ""
            "- Runner error UTC: $((Get-Date).ToUniversalTime().ToString('o'))"
            "- Runner error: $message"
        )
    }
    if ($captureStarted) {
        try {
            & $captureScript -Phase Stop -Scenario N1 -RunId $RunId -VmName $VmName
        } catch {
            Write-Warning "Could not stop NIC trace automatically: $($_.Exception.Message)"
        }
    }
    throw
}
