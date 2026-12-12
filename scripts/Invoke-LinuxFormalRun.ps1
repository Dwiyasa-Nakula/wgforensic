# Collect one registered formal row from the frozen v3 baseline.
# The v3 baseline is restored inside that runner. Never reuse an existing ID.
param(
    [Parameter(Mandatory)][ValidateSet('N0','N1','S0','S1','S2','S3','S4a','S4b','S5a','S5b')][string]$Scenario,
    [Parameter(Mandatory)][ValidateRange(1,5)][int]$Replicate,
    [string]$PeerManifest = '.\results\lifecycle-rehearsal\peer-prep-20261108-231349.json'
)

$ErrorActionPreference = 'Stop'
if ($Replicate -eq 5 -and $Scenario -ne 'S2') {
    throw 'Replicate 05 is reserved for a documented S2 replacement.'
}
if ($Replicate -eq 4 -and $Scenario -notin @('S0','S2','S4b')) {
    throw 'Replicate 04 is reserved for documented S0, S2, or S4b replacements.'
}
$projectRoot = Split-Path -Parent $PSScriptRoot
$runId = 'linux-{0}-{1:D2}' -f $Scenario, $Replicate
$runDir = Join-Path $projectRoot "results\lifecycle-study\$runId"
$registerPath = Join-Path $projectRoot 'results\run-register.csv'
$baselinePath = Join-Path $projectRoot 'results\formal-preflight\baseline-v3.json'
$baseline = Get-Content -LiteralPath $baselinePath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($baseline.new_baseline_name -ne 'baseline-pre-wireguard-v3-frozen-apt' -or
    $baseline.new_baseline_uuid -ne 'd136ee20-41b8-4c48-98f7-f6700fb2500a') {
    throw 'The recorded formal baseline is not v3.'
}
$rows = @(Import-Csv -LiteralPath $registerPath)
$row = @($rows | Where-Object { $_.run_id -eq $runId })
if ($row.Count -ne 1 -or $row[0].scenario_id -ne $Scenario -or $row[0].status -ne 'planned') {
    throw "Register row $runId is missing, duplicated, or no longer planned."
}
if (Test-Path -LiteralPath $runDir) {
    throw "Run output already exists: $runDir. Inspect it before retrying."
}
$preflightFiles = @(Get-ChildItem -LiteralPath (Join-Path $projectRoot 'results\formal-preflight') -Filter 'preflight-*.json' -File |
    Sort-Object LastWriteTimeUtc -Descending)
if ($preflightFiles.Count -eq 0) { throw 'No formal preflight record exists.' }
$preflightPath = $preflightFiles[0].FullName
$preflight = Get-Content -LiteralPath $preflightPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($preflight.ready_for_first_formal_run -ne $true -or
    $preflight.baseline_uuid -ne $baseline.new_baseline_uuid -or
    $preflight.checks.automatic_apt_control -ne $true -or
    $preflight.checks.baseline_disk_chain_record -ne $true) {
    throw 'The latest formal preflight does not clear v3.'
}
$baselineChainPath = Join-Path $projectRoot 'results\formal-preflight\v3-disk-chain.json'
$baselineChainHash = (Get-FileHash -LiteralPath $baselineChainPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($preflight.details.baseline_disk_chain_sha256 -ne $baselineChainHash) {
    throw 'The v3 disk-chain record changed after preflight.'
}
$driveRoot = [System.IO.Path]::GetPathRoot($projectRoot)
$availableGiB = [math]::Round(([System.IO.DriveInfo]::new($driveRoot)).AvailableFreeSpace / 1GB, 2)
if ($availableGiB -lt [int]$preflight.minimum_free_gib) {
    throw "Only $availableGiB GiB are free; preflight requires $($preflight.minimum_free_gib) GiB."
}
$requiredScripts = @(
    'Setup-LinuxStudyClientS0.sh', 'Start-LinuxStudyClientS1.sh',
    'Run-LinuxStudyClientS2.sh', 'Activate-LinuxStudyPeer.sh',
    'Collect-LinuxStudyPeerState.sh', 'send_nonwg_udp.py',
    'Control-LinuxStudyPeerWorkload.sh', 'peer_linux_study_workload.py',
    'Collect-LinuxLive.sh', 'export-ubuntu-pilot.py',
    'Get-UbuntuLive.ps1', 'Get-UbuntuPilot.ps1',
    'measure_linux_study_clock_session.py', 'Invoke-LinuxRehearsalCapture.ps1',
    'Invoke-LinuxN0Rehearsal.ps1', 'Invoke-LinuxN1Rehearsal.ps1',
    'Invoke-LinuxS0Rehearsal.ps1', 'Invoke-LinuxS1Rehearsal.ps1',
    'Invoke-LinuxS2Rehearsal.ps1', 'verify_linux_rehearsal.py',
    'hash_vbox_snapshot_chain.py', 'finalize_linux_formal_run.py',
    'Invoke-LinuxFormalRun.ps1', 'Invoke-LinuxFormalBatch.ps1',
    'Test-LinuxFormalPreflight.ps1',
    'Invoke-LinuxLifecycleFormal.ps1', 'apply_linux_lifecycle_action.py',
    'verify_linux_lifecycle.py', 'Preserve-LinuxS2CaptureStopFailure.ps1',
    'Preserve-LinuxS0MirrorFailure.ps1', 'preserve_linux_s4b_capture_overwrite.py'
)
foreach ($name in $requiredScripts) {
    $expected = $preflight.details.script_sha256.PSObject.Properties[$name].Value
    $actual = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $name) -Algorithm SHA256).Hash.ToLowerInvariant()
    if (-not $expected -or $expected -ne $actual) {
        throw "Script $name changed after the preflight or was not inventoried. Run Test-LinuxFormalPreflight.ps1 again."
    }
}
$protocolPath = Join-Path $projectRoot 'docs\formal-linux-protocol-v1.md'
$protocolHash = (Get-FileHash -LiteralPath $protocolPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($preflight.details.protocol_sha256 -ne $protocolHash) {
    throw 'The formal procedure changed after preflight. Run Test-LinuxFormalPreflight.ps1 again.'
}
foreach ($name in @('formal-linux-amendment-20261109-s2-id.md', 'formal-linux-amendment-20261110-lifecycle-tools.md', 'formal-linux-amendment-20261110-s2-capture.md', 'formal-linux-amendment-20261110-apt-mirror.md', 'formal-linux-amendment-20261110-s4b-capture.md')) {
    $amendmentPath = Join-Path $projectRoot "docs\$name"
    $expectedAmendmentHash = $null
    if ($null -ne $preflight.details.amendment_sha256) {
        $property = $preflight.details.amendment_sha256.PSObject.Properties[$name]
        if ($null -ne $property) { $expectedAmendmentHash = $property.Value }
    }
    $actualAmendmentHash = (Get-FileHash -LiteralPath $amendmentPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if (-not $expectedAmendmentHash -or $expectedAmendmentHash -ne $actualAmendmentHash) {
        throw "Amendment $name changed after preflight. Run Test-LinuxFormalPreflight.ps1 again."
    }
}
$lifecycle = $Scenario -in @('S3','S4a','S4b','S5a','S5b')
$runnerPath = if ($lifecycle) {
    Join-Path $PSScriptRoot 'Invoke-LinuxLifecycleFormal.ps1'
} else {
    Join-Path $PSScriptRoot "Invoke-Linux${Scenario}Rehearsal.ps1"
}
$arguments = @{ BaselineSnapshot = $baseline.new_baseline_name }
if ($lifecycle) {
    $arguments.Scenario = $Scenario
    $arguments.Replicate = $Replicate
} else {
    $arguments.RunId = $runId
}
if ($Scenario -in @('S0','S1','S2','S3','S4a','S4b','S5a','S5b')) {
    $arguments.PeerManifest = (Resolve-Path -LiteralPath $PeerManifest -ErrorAction Stop).Path
}
Write-Host "Formal collection $runId from baseline $($baseline.new_baseline_name)."
Write-Host "Preflight: $preflightPath"
try {
    & $runnerPath @arguments
    $finalizer = Join-Path $PSScriptRoot 'finalize_linux_formal_run.py'
    & python $finalizer $runId --preflight $preflightPath
    if ($LASTEXITCODE -ne 0) { throw 'Evidence finalization failed; inspect the preserved run folder.' }
} catch {
    if (Test-Path -LiteralPath $runDir) {
        $errorText = $_.Exception.Message -replace '[\r\n]+', ' '
        $rows = @(Import-Csv -LiteralPath $registerPath)
        $row = @($rows | Where-Object { $_.run_id -eq $runId })
        if ($row.Count -eq 1 -and $row[0].status -eq 'planned') {
            $row[0].status = 'invalid'
            $row[0].baseline_snapshot_id = $baseline.new_baseline_uuid
            $row[0].notes = "Preserved partial run at results/lifecycle-study/$runId; $errorText"
            $temporary = "$registerPath.tmp"
            $rows | Export-Csv -LiteralPath $temporary -NoTypeInformation -Encoding UTF8
            Move-Item -LiteralPath $temporary -Destination $registerPath -Force
        }
    }
    throw
}
