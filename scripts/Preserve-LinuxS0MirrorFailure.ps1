# Preserve the S0-02 attempt that stopped after Ubuntu's APT mirror returned
# inconsistent index sizes. The run remains invalid and is never retried.
param(
    [string]$VmName = 'WGCleanENV',
    [string]$VmHost = '192.168.56.10',
    [string]$VmUser = 'ubuntu'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$runId = 'linux-S0-02'
$runDir = Join-Path $root "results\lifecycle-study\$runId"
$registerPath = Join-Path $root 'results\run-register.csv'
$capturePath = Join-Path $runDir 'capture.json'
$recordPath = Join-Path $runDir 'invalid-preservation.json'
$liveId = "$runId-invalid"
$liveManifest = Join-Path $root "vm-data\wg-live-$liveId\manifest.json"
$exportManifest = Join-Path $root "vm-data\wg-pilot-$liveId\export-manifest.json"
$snapshotName = "$runId-invalid-post"
$vbox = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
$vboxConfig = Join-Path $env:USERPROFILE 'VirtualBox VMs\WGCleanENV\WGCleanENV.vbox'
if ($VmName -ne 'WGCleanENV' -or $VmHost -ne '192.168.56.10' -or
    -not (Test-Path -LiteralPath $capturePath -PathType Leaf) -or
    (Test-Path -LiteralPath $recordPath) -or
    (Test-Path -LiteralPath $liveManifest) -or
    (Test-Path -LiteralPath $exportManifest)) {
    throw 'Expected S0-02 state is absent, modified, or already preserved.'
}
$capture = Get-Content -LiteralPath $capturePath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($capture.run_id -ne $runId -or $capture.status -ne 'trace_collected' -or
    $capture.pcap_path -ne 'outer.pcap') {
    throw 'The recorded S0-02 NIC capture is incomplete or does not match this attempt.'
}
$pcapPath = Join-Path $runDir 'outer.pcap'
$pcapHash = (Get-FileHash -LiteralPath $pcapPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($pcapHash -ne $capture.pcap_sha256 -or
    (Get-Item -LiteralPath $pcapPath).Length -ne $capture.pcap_bytes) {
    throw 'The S0-02 PCAP differs from its finalized capture record.'
}
$rows = @(Import-Csv -LiteralPath $registerPath)
$row = @($rows | Where-Object { $_.run_id -eq $runId })
if ($row.Count -ne 1 -or $row[0].status -ne 'invalid') {
    throw 'The register must already mark S0-02 invalid.'
}

function Invoke-StudyVBox {
    param([string[]]$Arguments)
    $previous = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $output = @(& $vbox @Arguments 2>&1 | ForEach-Object { $_.ToString() })
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previous }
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
Write-Host 'Collecting the invalid S0-02 client state before shutdown.'
& (Join-Path $PSScriptRoot 'Get-UbuntuLive.ps1') -VmHost $VmHost -VmUser $VmUser -RunId $liveId
if ($LASTEXITCODE -ne 0) { throw 'Partial live acquisition failed; leave the VM running.' }
& (Join-Path $PSScriptRoot 'Get-UbuntuPilot.ps1') -VmHost $VmHost -VmUser $VmUser -RunId $liveId
if ($LASTEXITCODE -ne 0) { throw 'Partial sanitized export failed; leave the VM running.' }
$clockAfter = Join-Path $runDir 'clock-after-failure.json'
& python (Join-Path $PSScriptRoot 'measure_linux_study_clock_session.py') --host $VmHost --user $VmUser --output $clockAfter
if ($LASTEXITCODE -ne 0) { throw 'Post-failure clock measurement failed; leave the VM running.' }

Write-Host 'Requesting normal shutdown of the invalid S0-02 client.'
$shutdown = Invoke-StudyVBox -Arguments @('controlvm', $VmName, 'acpipowerbutton')
if ($shutdown.exit_code -ne 0) { throw 'ACPI shutdown request failed; leave the VM state intact.' }
$off = $false
for ($attempt = 0; $attempt -lt 60; $attempt++) {
    try {
        if ((Get-StudyVmState) -eq 'poweroff') { $off = $true; break }
    } catch {
        # VirtualBox may temporarily lock the VM while it is stopping.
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
    reason = 'Ubuntu security mirror returned inconsistent package-index size during apt-get update; S0 setup stopped before package installation.'
    original_capture_record = $capturePath
    pcap_sha256 = $pcapHash
    live_manifest = $liveManifest
    live_manifest_sha256 = (Get-FileHash -LiteralPath $liveManifest -Algorithm SHA256).Hash.ToLowerInvariant()
    sanitized_export_manifest = $exportManifest
    sanitized_export_manifest_sha256 = (Get-FileHash -LiteralPath $exportManifest -Algorithm SHA256).Hash.ToLowerInvariant()
    clock_after_failure = $clockAfter
    post_snapshot_name = $snapshotName
    post_snapshot_uuid = $chain.snapshot_uuid
    disk_chain = $chainPath
    disk_chain_sha256 = (Get-FileHash -LiteralPath $chainPath -Algorithm SHA256).Hash.ToLowerInvariant()
    collection_started_utc = $startedUtc
    collection_ended_utc = (Get-Date).ToUniversalTime().ToString('o')
    note = 'The failed package-mirror update is an infrastructure fault, not a negative WireGuard observation.'
} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $recordPath -Encoding UTF8
$rows = @(Import-Csv -LiteralPath $registerPath)
$row = @($rows | Where-Object { $_.run_id -eq $runId })
if ($row.Count -ne 1 -or $row[0].status -ne 'invalid') { throw 'Register changed during preservation.' }
$row[0].post_checkpoint_id = $chain.snapshot_uuid
$row[0].pcap_sha256 = $pcapHash
$row[0].notes = 'Invalid S0 setup: Ubuntu mirror index mismatch; invalid-preservation.json and invalid-disk-chain.json; not a scored replicate.'
$temporary = "$registerPath.tmp"
$rows | Export-Csv -LiteralPath $temporary -NoTypeInformation -Encoding UTF8
Move-Item -LiteralPath $temporary -Destination $registerPath -Force
Write-Host "Invalid attempt preserved: $recordPath"
Write-Host "Invalid post snapshot: $snapshotName $($chain.snapshot_uuid)"
