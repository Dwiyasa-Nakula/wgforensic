# Preserve the partial S2-01 state after the formal peer-witness ID rejection.
# Run on the Windows account that owns WGCleanENV while that client is running.
param(
    [string]$VmName = 'WGCleanENV',
    [string]$VmHost = '192.168.56.10',
    [string]$VmUser = 'ubuntu'
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$runId = 'linux-S2-01'
$runDir = Join-Path $projectRoot "results\lifecycle-study\$runId"
$capturePath = Join-Path $runDir 'capture.json'
$recordPath = Join-Path $runDir 'invalid-preservation.json'
$registerPath = Join-Path $projectRoot 'results\run-register.csv'
$vbox = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
$snapshotName = "$runId-invalid-post"
$liveRunId = "$runId-invalid"
if (-not (Test-Path -LiteralPath $capturePath -PathType Leaf) -or
    (Test-Path -LiteralPath $recordPath) -or
    (Test-Path -LiteralPath (Join-Path $runDir 'invalid-disk-chain.json'))) {
    throw 'Partial S2-01 capture is absent or this preservation has already started.'
}
$capture = Get-Content -LiteralPath $capturePath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($capture.run_id -ne $runId -or $capture.status -ne 'trace_collected') {
    throw 'The partial NIC trace does not match invalid S2-01.'
}
$rows = @(Import-Csv -LiteralPath $registerPath)
$row = @($rows | Where-Object { $_.run_id -eq $runId })
if ($row.Count -ne 1 -or $row[0].status -ne 'invalid') {
    throw 'The register must already mark S2-01 invalid.'
}

function Get-StudyVmState {
    $previous = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $output = @(& $vbox showvminfo $VmName --machinereadable 2>&1 | ForEach-Object { $_.ToString() })
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    if ($code -ne 0) { throw "Cannot inspect ${VmName}: $($output -join ' ')" }
    $match = [regex]::Match(($output -join "`n"), '(?m)^VMState="([^"]+)"$')
    if (-not $match.Success) { throw 'VBoxManage did not report VMState.' }
    return $match.Groups[1].Value
}
if ((Get-StudyVmState) -ne 'running') {
    throw 'Leave the partial S2-01 client running for live preservation; this helper does not restore a snapshot.'
}

$pcapPath = Join-Path $runDir $capture.pcap_path
$pcapHash = (Get-FileHash -LiteralPath $pcapPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($pcapHash -ne $capture.pcap_sha256) { throw 'Partial PCAP hash differs from capture.json.' }
$startedUtc = (Get-Date).ToUniversalTime().ToString('o')
Write-Host 'Collecting the invalid attempt while the client is still running.'
& (Join-Path $PSScriptRoot 'Get-UbuntuLive.ps1') -VmHost $VmHost -VmUser $VmUser -RunId $liveRunId
if ($LASTEXITCODE -ne 0) { throw 'Partial live acquisition failed; leave the VM running.' }
& (Join-Path $PSScriptRoot 'Get-UbuntuPilot.ps1') -VmHost $VmHost -VmUser $VmUser -RunId $liveRunId
if ($LASTEXITCODE -ne 0) { throw 'Partial sanitized export failed; leave the VM running.' }
$clockAfter = Join-Path $runDir 'clock-after-failure.json'
& python (Join-Path $PSScriptRoot 'measure_linux_study_clock_session.py') --host $VmHost --user $VmUser --output $clockAfter
if ($LASTEXITCODE -ne 0) { throw 'Partial clock measurement failed; leave the VM running.' }

Write-Host 'Requesting normal shutdown of the invalid attempt before its disk snapshot.'
& $vbox controlvm $VmName acpipowerbutton
if ($LASTEXITCODE -ne 0) { throw 'ACPI shutdown request failed; leave the VM state intact.' }
$off = $false
for ($attempt = 0; $attempt -lt 60; $attempt++) {
    if ((Get-StudyVmState) -eq 'poweroff') { $off = $true; break }
    Start-Sleep -Seconds 2
}
if (-not $off) { throw 'Client did not power off within two minutes; do not force it down.' }
Start-Sleep -Seconds 10
$previous = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $snapshotOutput = @(& $vbox snapshot $VmName take $snapshotName 2>&1 | ForEach-Object { $_.ToString() })
    $snapshotCode = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $previous
}
$snapshotOutput | Set-Content -LiteralPath (Join-Path $runDir 'invalid-post-snapshot.txt') -Encoding UTF8
if ($snapshotCode -ne 0) { throw 'Invalid post snapshot failed; inspect invalid-post-snapshot.txt.' }

$chainPath = Join-Path $runDir 'invalid-disk-chain.json'
& python (Join-Path $PSScriptRoot 'hash_vbox_snapshot_chain.py') --vbox (Join-Path $env:USERPROFILE 'VirtualBox VMs\WGCleanENV\WGCleanENV.vbox') --snapshot $snapshotName --output $chainPath
if ($LASTEXITCODE -ne 0) { throw 'Invalid snapshot VDI chain could not be hashed.' }
$chain = Get-Content -LiteralPath $chainPath -Raw -Encoding UTF8 | ConvertFrom-Json
$liveManifest = Join-Path $projectRoot "vm-data\wg-live-$liveRunId\manifest.json"
$exportManifest = Join-Path $projectRoot "vm-data\wg-pilot-$liveRunId\export-manifest.json"
[ordered]@{
    run_id = $runId
    status = 'invalid'
    reason = 'Peer witness and control scripts rejected the formal run ID before HTTP/DNS workload.'
    collection_started_utc = $startedUtc
    collection_ended_utc = (Get-Date).ToUniversalTime().ToString('o')
    original_capture_sha256 = $pcapHash
    live_manifest = $liveManifest
    live_manifest_sha256 = (Get-FileHash -LiteralPath $liveManifest -Algorithm SHA256).Hash.ToLowerInvariant()
    sanitized_export_manifest = $exportManifest
    sanitized_export_manifest_sha256 = (Get-FileHash -LiteralPath $exportManifest -Algorithm SHA256).Hash.ToLowerInvariant()
    clock_after_failure = $clockAfter
    post_snapshot_name = $snapshotName
    post_snapshot_uuid = $chain.snapshot_uuid
    disk_chain = $chainPath
    disk_chain_sha256 = (Get-FileHash -LiteralPath $chainPath -Algorithm SHA256).Hash.ToLowerInvariant()
    note = 'Acquisition happened after the failed workload start and after NIC tracing had stopped. It is not an S2 completion or a formal replicate.'
} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $recordPath -Encoding UTF8

$rows = @(Import-Csv -LiteralPath $registerPath)
$row = @($rows | Where-Object { $_.run_id -eq $runId })
if ($row.Count -ne 1 -or $row[0].status -ne 'invalid') { throw 'Register changed during preservation.' }
$row[0].post_checkpoint_id = $chain.snapshot_uuid
$row[0].pcap_sha256 = $pcapHash
$row[0].notes = 'Invalid before S2 workload: peer ID guard; invalid-preservation.json and invalid-disk-chain.json; not a completed replicate.'
$temporary = "$registerPath.tmp"
$rows | Export-Csv -LiteralPath $temporary -NoTypeInformation -Encoding UTF8
Move-Item -LiteralPath $temporary -Destination $registerPath -Force
Write-Host "Invalid attempt preserved: $recordPath"
Write-Host "Invalid post snapshot: $snapshotName $($chain.snapshot_uuid)"
