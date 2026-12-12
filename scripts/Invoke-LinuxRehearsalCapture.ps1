param(
    [Parameter(Mandatory)][ValidateSet('Start','Stop','FinalizeStopped')][string]$Phase,
    [Parameter(Mandatory)][ValidateSet('N0','N1','S0','S1','S2','S3','S4a','S4b','S5a','S5b')][string]$Scenario,
    [Parameter(Mandatory)][string]$RunId,
    [string]$VmName = 'WGCleanENV',
    [ValidateRange(1,8)][int]$NicNumber = 2,
    [ValidateSet('Main','AfterRestart')][string]$Segment = 'Main'
)

$ErrorActionPreference = 'Stop'
if ($RunId -notmatch '^(rehearsal-(N0|N1|S0|S1|S2)|linux-(N0|N1|S0|S1|S2|S3|S4a|S4b|S5a|S5b))-[0-9]{2,}$' -or
    $RunId -notmatch "^(rehearsal|linux)-$Scenario-") {
    throw 'RunId must match the scenario, for example rehearsal-S1-01 or linux-S1-01.'
}
if ($VmName -notmatch '^[A-Za-z0-9_.-]+$') { throw 'Invalid VM name.' }
$vbox = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
if (-not (Test-Path -LiteralPath $vbox -PathType Leaf)) { throw "VBoxManage not found: $vbox" }
$projectRoot = Split-Path -Parent $PSScriptRoot
$studyFolder = if ($RunId.StartsWith('linux-')) { 'lifecycle-study' } else { 'lifecycle-rehearsal' }
$runDir = Join-Path $projectRoot "results\$studyFolder\$RunId"
$pcapName = if ($Segment -eq 'AfterRestart') { 'outer-after-restart.pcap' } else { 'outer.pcap' }
$manifestName = if ($Segment -eq 'AfterRestart') { 'capture-after-restart.json' } else { 'capture.json' }
$pcap = Join-Path $runDir $pcapName
$manifestPath = Join-Path $runDir $manifestName
$traceName = "nictrace$NicNumber"
$traceFileName = "nictracefile$NicNumber"

if ($Phase -eq 'Start') {
    if ($Segment -eq 'AfterRestart' -and $Scenario -ne 'S4b') {
        throw 'The AfterRestart segment is limited to S4b.'
    }
    if ($Segment -eq 'Main' -and (Test-Path -LiteralPath $runDir)) { throw "Run directory already exists: $runDir" }
    $mainCapture = Join-Path $runDir 'capture.json'
    $mainReady = (Test-Path -LiteralPath $mainCapture -PathType Leaf) -and
        ((Get-Content -LiteralPath $mainCapture -Raw -Encoding UTF8 | ConvertFrom-Json).status -eq 'trace_collected')
    if ($Segment -eq 'AfterRestart' -and
        ((-not (Test-Path -LiteralPath $runDir -PathType Container)) -or
         (-not $mainReady) -or
         (Test-Path -LiteralPath $manifestPath))) {
        throw 'AfterRestart requires an existing main capture and a new segment path.'
    }
    if ($Segment -eq 'AfterRestart') {
        $mainRecord = Get-Content -LiteralPath $mainCapture -Raw -Encoding UTF8 | ConvertFrom-Json
        $preservedMain = Join-Path $runDir 'outer-before-restart.pcap'
        if ($mainRecord.pcap_path -ne 'outer-before-restart.pcap' -or
            -not (Test-Path -LiteralPath $preservedMain -PathType Leaf) -or
            (Get-Item -LiteralPath $preservedMain).Length -ne [int64]$mainRecord.pcap_bytes -or
            (Get-FileHash -LiteralPath $preservedMain -Algorithm SHA256).Hash.ToLowerInvariant() -ne $mainRecord.pcap_sha256) {
            throw 'The S4b main capture was not preserved before the restart.'
        }
    }
    $vmInfo = & $vbox showvminfo $VmName --machinereadable 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Cannot inspect $VmName. Run this from the same Windows account as VirtualBox. $vmInfo" }
    if (($vmInfo -join "`n") -notmatch '(?m)^VMState="running"$') {
        throw "$VmName must be running before starting NIC tracing."
    }
    if (($vmInfo -join "`n") -notmatch "(?m)^nic$NicNumber=`"hostonly`"$") {
        throw "VirtualBox NIC $NicNumber is not reported as host-only; check the VM adapter number before tracing."
    }
    if ($Segment -eq 'Main') { New-Item -ItemType Directory -Path $runDir | Out-Null }
    $vboxInfoName = if ($Segment -eq 'AfterRestart') { 'vbox-after-restart.txt' } else { 'vbox-before.txt' }
    $vmInfo | Set-Content -LiteralPath (Join-Path $runDir $vboxInfoName) -Encoding UTF8
    $startUtc = (Get-Date).ToUniversalTime().ToString('o')
    & $vbox controlvm $VmName $traceFileName $pcap
    if ($LASTEXITCODE -ne 0) { throw 'Could not set the NIC trace file. Inspect vbox-before.txt.' }
    & $vbox controlvm $VmName $traceName on
    if ($LASTEXITCODE -ne 0) { throw 'Could not start NIC tracing. Inspect the VM and run directory.' }
    [pscustomobject]@{
        run_id = $RunId
        scenario_id = $Scenario
        status = 'tracing'
        vm_name = $VmName
        nic_number = $NicNumber
        trace_start_utc = $startUtc
        trace_stop_utc = $null
        stop_method = $null
        segment = $Segment
        pcap_path = $pcapName
        pcap_bytes = $null
        pcap_sha256 = $null
        note = "$studyFolder collector record; scenario actions and peer ground truth are separate."
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
    if ($Segment -eq 'Main') { @(
        "# $RunId"
        ""
        "- Scenario: $Scenario"
        "- Client VM: $VmName"
        "- Baseline restored before this run (snapshot UUID):"
        "- Host/client/peer clock records:"
        "- Scenario action and UTC time:"
        "- Client live bundle:"
        "- Peer ground-truth folder and hashes:"
        "- Post-run snapshot UUID:"
        "- Acquisition warnings:"
        ""
        "Keep private keys out of this file."
    ) | Set-Content -LiteralPath (Join-Path $runDir 'run-notes.md') -Encoding UTF8 }
    Write-Host "NIC $NicNumber trace started: $pcap"
    Write-Host "Perform the $Scenario actions, then run this script with -Phase Stop before shutting down the client."
    return
}

if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
    throw "Run manifest missing: $manifestPath"
}
$manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($manifest.status -ne 'tracing' -or $manifest.run_id -ne $RunId -or
    $manifest.scenario_id -ne $Scenario -or $manifest.vm_name -ne $VmName -or
    [int]$manifest.nic_number -ne $NicNumber) {
    throw 'Run manifest does not match this stop command or tracing is already stopped.'
}
if ($Phase -eq 'FinalizeStopped') {
    if ($Scenario -ne 'S4b' -or $Segment -ne 'Main') {
        throw 'FinalizeStopped is limited to the S4b pre-restart segment.'
    }
    $vmInfo = @(& $vbox showvminfo $VmName --machinereadable 2>&1)
    if ($LASTEXITCODE -ne 0 -or ($vmInfo -join "`n") -notmatch '(?m)^VMState="poweroff"$') {
        throw 'S4b VM must be powered off before finalizing the interrupted trace.'
    }
} else {
    & $vbox controlvm $VmName $traceName off
    if ($LASTEXITCODE -ne 0) {
        throw 'Could not stop NIC tracing. Inspect the VM state and trace file.'
    }
}
if (-not (Test-Path -LiteralPath $pcap -PathType Leaf)) { throw "Trace file missing: $pcap" }
$file = Get-Item -LiteralPath $pcap
$manifest.status = 'trace_collected'
$manifest.trace_stop_utc = (Get-Date).ToUniversalTime().ToString('o')
$stopMethod = if ($Phase -eq 'FinalizeStopped') { 'VirtualBox poweroff' } else { 'controlvm trace off' }
$manifest | Add-Member -NotePropertyName stop_method -NotePropertyValue $stopMethod -Force
$manifest.pcap_bytes = $file.Length
$manifest.pcap_sha256 = (Get-FileHash -LiteralPath $pcap -Algorithm SHA256).Hash.ToLowerInvariant()
$manifest | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
Write-Host "NIC trace stopped: $pcap"
Write-Host "SHA-256: $($manifest.pcap_sha256)"
Write-Host 'Copy peer logs and complete run-notes.md before restoring the baseline.'
