# Preserve linux-S2-02 after the capture helper stopped NIC tracing but failed
# to write stop_method. This never turns an invalid attempt into a valid row.
param([string]$VmName = 'WGCleanENV')

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$runId = 'linux-S2-02'
$runDir = Join-Path $projectRoot "results\lifecycle-study\$runId"
$registerPath = Join-Path $projectRoot 'results\run-register.csv'
$capturePath = Join-Path $runDir 'capture.json'
$pcapPath = Join-Path $runDir 'outer.pcap'
$recordPath = Join-Path $runDir 'invalid-preservation.json'
$captureObservationPath = Join-Path $runDir 'invalid-capture-observation.json'
$snapshotName = "$runId-invalid-post"
$vbox = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
$vboxConfig = Join-Path $env:USERPROFILE 'VirtualBox VMs\WGCleanENV\WGCleanENV.vbox'
if ($VmName -ne 'WGCleanENV' -or
    -not (Test-Path -LiteralPath $capturePath -PathType Leaf) -or
    -not (Test-Path -LiteralPath $pcapPath -PathType Leaf) -or
    (Test-Path -LiteralPath $recordPath) -or
    (Test-Path -LiteralPath $captureObservationPath)) {
    throw 'Expected S2-02 evidence is missing, the VM name changed, or preservation already completed.'
}
$capture = Get-Content -LiteralPath $capturePath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($capture.run_id -ne $runId -or $capture.status -ne 'tracing' -or
    $capture.pcap_path -ne 'outer.pcap') {
    throw 'The original capture record is not the documented S2-02 stop-method failure.'
}
$rows = @(Import-Csv -LiteralPath $registerPath)
$row = @($rows | Where-Object { $_.run_id -eq $runId })
if ($row.Count -ne 1 -or $row[0].status -ne 'invalid') {
    throw 'The register must still mark S2-02 invalid.'
}
$liveManifest = Join-Path $projectRoot "vm-data\wg-live-$runId\manifest.json"
$exportManifest = Join-Path $projectRoot "vm-data\wg-pilot-$runId\export-manifest.json"
$peerManifest = Join-Path $runDir "wg-peer-$runId\manifest.sha256"
foreach ($path in @($liveManifest, $exportManifest, $peerManifest,
    (Join-Path $runDir 'clock-after.json'), (Join-Path $runDir 'peer-clock-after.json'))) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Already-copied evidence is missing: $path. Leave the VM running."
    }
}

function Invoke-StudyVBox {
    param([string[]]$Arguments)
    $prior = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $output = @(& $vbox @Arguments 2>&1 | ForEach-Object { $_.ToString() })
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $prior }
    return [pscustomobject]@{ output = $output; exit_code = $code }
}
function Get-StudyVmState {
    $result = Invoke-StudyVBox -Arguments @('showvminfo', $VmName, '--machinereadable')
    if ($result.exit_code -ne 0) { throw "Cannot inspect client VM: $($result.output -join ' ')" }
    $match = [regex]::Match(($result.output -join "`n"), '(?m)^VMState="([^"]+)"$')
    if (-not $match.Success) { throw 'VBoxManage did not report VMState.' }
    return $match.Groups[1].Value
}
if ((Get-StudyVmState) -ne 'running') {
    throw 'Leave WGCleanENV running until this preservation helper completes.'
}
$startedUtc = (Get-Date).ToUniversalTime().ToString('o')
$traceOff = Invoke-StudyVBox -Arguments @('controlvm', $VmName, 'nictrace2', 'off')
if ($traceOff.exit_code -ne 0) { throw 'Could not confirm NIC 2 tracing is off. Leave the VM running.' }
$firstHash = (Get-FileHash -LiteralPath $pcapPath -Algorithm SHA256).Hash.ToLowerInvariant()
$firstSize = (Get-Item -LiteralPath $pcapPath).Length
Start-Sleep -Seconds 3
$secondHash = (Get-FileHash -LiteralPath $pcapPath -Algorithm SHA256).Hash.ToLowerInvariant()
$secondSize = (Get-Item -LiteralPath $pcapPath).Length
if ($firstHash -ne $secondHash -or $firstSize -ne $secondSize) {
    throw 'PCAP changed after tracing was turned off; leave the VM running for review.'
}
[ordered]@{
    run_id = $runId
    original_capture_record = $capturePath
    original_capture_status = $capture.status
    physical_trace_off_command = 'VBoxManage controlvm WGCleanENV nictrace2 off'
    physical_trace_off_exit_code = $traceOff.exit_code
    first_hash_utc = $startedUtc
    second_hash_utc = (Get-Date).ToUniversalTime().ToString('o')
    pcap_bytes = $secondSize
    pcap_sha256 = $secondHash
    note = 'The original capture.json remains unfinalized. This is an invalid formal attempt.'
} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $captureObservationPath -Encoding UTF8

Write-Host 'Requesting normal shutdown of the invalid S2-02 client.'
$shutdown = Invoke-StudyVBox -Arguments @('controlvm', $VmName, 'acpipowerbutton')
if ($shutdown.exit_code -ne 0) { throw 'ACPI shutdown request failed; leave the VM state intact.' }
$off = $false
for ($attempt = 0; $attempt -lt 60; $attempt++) {
    try {
        if ((Get-StudyVmState) -eq 'poweroff') { $off = $true; break }
    } catch {
        # The VM may be temporarily locked while it is stopping.
    }
    Start-Sleep -Seconds 2
}
if (-not $off) { throw 'Client did not power off within two minutes; do not force it down.' }
Start-Sleep -Seconds 10
$snapshot = Invoke-StudyVBox -Arguments @('snapshot', $VmName, 'take', $snapshotName)
$snapshot.output | Set-Content -LiteralPath (Join-Path $runDir 'invalid-post-snapshot.txt') -Encoding UTF8
if ($snapshot.exit_code -ne 0) { throw 'Invalid post snapshot failed; inspect invalid-post-snapshot.txt.' }
$chainPath = Join-Path $runDir 'invalid-disk-chain.json'
& python (Join-Path $PSScriptRoot 'hash_vbox_snapshot_chain.py') --vbox $vboxConfig --snapshot $snapshotName --output $chainPath
if ($LASTEXITCODE -ne 0) { throw 'Invalid snapshot VDI chain could not be hashed.' }
$chain = Get-Content -LiteralPath $chainPath -Raw -Encoding UTF8 | ConvertFrom-Json
[ordered]@{
    run_id = $runId
    status = 'invalid'
    reason = 'NIC trace was turned off after the S2 workload, but capture.json finalization failed on an absent stop_method property.'
    original_capture_record = $capturePath
    capture_observation = $captureObservationPath
    capture_observation_sha256 = (Get-FileHash -LiteralPath $captureObservationPath -Algorithm SHA256).Hash.ToLowerInvariant()
    pcap_sha256 = $secondHash
    pcap_bytes = $secondSize
    live_manifest = $liveManifest
    live_manifest_sha256 = (Get-FileHash -LiteralPath $liveManifest -Algorithm SHA256).Hash.ToLowerInvariant()
    sanitized_export_manifest = $exportManifest
    sanitized_export_manifest_sha256 = (Get-FileHash -LiteralPath $exportManifest -Algorithm SHA256).Hash.ToLowerInvariant()
    peer_manifest = $peerManifest
    peer_manifest_sha256 = (Get-FileHash -LiteralPath $peerManifest -Algorithm SHA256).Hash.ToLowerInvariant()
    post_snapshot_name = $snapshotName
    post_snapshot_uuid = $chain.snapshot_uuid
    disk_chain = $chainPath
    disk_chain_sha256 = (Get-FileHash -LiteralPath $chainPath -Algorithm SHA256).Hash.ToLowerInvariant()
    completed_utc = (Get-Date).ToUniversalTime().ToString('o')
    note = 'This preserves a failed collection; it does not convert S2-02 into a scored replicate.'
} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $recordPath -Encoding UTF8
$rows = @(Import-Csv -LiteralPath $registerPath)
$row = @($rows | Where-Object { $_.run_id -eq $runId })
if ($row.Count -ne 1 -or $row[0].status -ne 'invalid') { throw 'Register changed during preservation.' }
$row[0].post_checkpoint_id = $chain.snapshot_uuid
$row[0].pcap_sha256 = $secondHash
$row[0].notes = 'Invalid capture finalization; invalid-preservation.json and invalid-disk-chain.json; not a scored replicate.'
$temporary = "$registerPath.tmp"
$rows | Export-Csv -LiteralPath $temporary -NoTypeInformation -Encoding UTF8
Move-Item -LiteralPath $temporary -Destination $registerPath -Force
Write-Host "Invalid attempt preserved: $recordPath"
Write-Host "Invalid post snapshot: $snapshotName $($chain.snapshot_uuid)"
