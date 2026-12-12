# Read-only host preflight for the controlled Linux matrix. Run in the Windows
# account that owns the VirtualBox VMs; this script never restores or boots one.
param(
    [string]$ClientVm = 'WGCleanENV',
    [string]$PeerVm = 'Ubuntu_24.04_VB_LinuxVMImages.COM',
    [string]$PeerHost = '192.168.56.20',
    [string]$PeerUser = 'ubuntu',
    [ValidateRange(1,100)][int]$MinimumFreeGiB = 30
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$v2Path = Join-Path $projectRoot 'results\lifecycle-rehearsal\ssh-baseline-v2.json'
$v3Path = Join-Path $projectRoot 'results\formal-preflight\baseline-v3.json'
$baselinePath = if (Test-Path -LiteralPath $v3Path -PathType Leaf) { $v3Path } else { $v2Path }
$peerPath = Join-Path $projectRoot 'results\lifecycle-rehearsal\peer-prep-20261108-231349.json'
$baseline = Get-Content -LiteralPath $baselinePath -Raw -Encoding UTF8 | ConvertFrom-Json
$peer = Get-Content -LiteralPath $peerPath -Raw -Encoding UTF8 | ConvertFrom-Json
$vbox = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
function Invoke-StudyNative {
    param([string]$Command, [string[]]$Arguments)
    $previousPreference = $ErrorActionPreference
    try {
        # Windows PowerShell can promote native stderr progress to an error.
        $ErrorActionPreference = 'Continue'
        $output = @(& $Command @Arguments 2>&1 | ForEach-Object { $_.ToString() })
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousPreference
    }
    return [pscustomobject]@{ output = $output; exit_code = $exitCode }
}
$checks = [ordered]@{}
$details = [ordered]@{}
$checks.baseline_record = ($baseline.new_baseline_uuid -match '^[0-9a-fA-F-]{36}$' -and
    $baseline.client_wireguard_absent -eq $true -and
    $baseline.client_shut_down_normally -eq $true -and
    (($baselinePath -eq $v2Path -and
        $baseline.new_baseline_name -eq 'baseline-pre-wireguard-v2' -and
        $baseline.new_baseline_uuid -eq '23e94275-bdfb-444d-9df1-4dfe07e955db') -or
     ($baselinePath -eq $v3Path -and
        $baseline.new_baseline_name -eq 'baseline-pre-wireguard-v3-frozen-apt' -and
        $baseline.parent_baseline_uuid -eq '23e94275-bdfb-444d-9df1-4dfe07e955db' -and
        $baseline.automatic_apt_actions_disabled -eq $true)))
$checks.automatic_apt_control = $false
if ($baselinePath -eq $v3Path -and $baseline.automatic_apt_actions_disabled -eq $true -and
    (Test-Path -LiteralPath $baseline.verify_record -PathType Leaf) -and
    (Test-Path -LiteralPath $baseline.prepare_record -PathType Leaf)) {
    $freezeVerification = Get-Content -LiteralPath $baseline.verify_record -Raw -Encoding UTF8 | ConvertFrom-Json
    $checks.automatic_apt_control = ($freezeVerification.phase -eq 'verify' -and
        $freezeVerification.apt_freeze_sha256 -eq
        (Get-Content -LiteralPath $baseline.prepare_record -Raw -Encoding UTF8 | ConvertFrom-Json).apt_freeze_sha256 -and
        $freezeVerification.dpkg_audit.exit_code -eq 0 -and
        $freezeVerification.wireguard_tools_installed -eq $false)
}
$baselineChainPath = Join-Path $projectRoot 'results\formal-preflight\v3-disk-chain.json'
$checks.baseline_disk_chain_record = $false
if (Test-Path -LiteralPath $baselineChainPath -PathType Leaf) {
    $baselineChain = Get-Content -LiteralPath $baselineChainPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $checks.baseline_disk_chain_record = ($baselineChain.snapshot_uuid -eq $baseline.new_baseline_uuid -and
        $baselineChain.metadata_only -eq $false -and
        @($baselineChain.chain_root_to_snapshot).Count -eq 3 -and
        @($baselineChain.chain_root_to_snapshot | Where-Object { $_.sha256 -match '^[0-9a-f]{64}$' }).Count -eq 3)
    $details.baseline_disk_chain_sha256 = (Get-FileHash -LiteralPath $baselineChainPath -Algorithm SHA256).Hash.ToLowerInvariant()
}
$checks.peer_record = ($peer.hostonly_ip -eq '192.168.56.20/24' -and
    $peer.peer_public_key -match '^[A-Za-z0-9+/]{43}=$')
$checks.vbox_available = Test-Path -LiteralPath $vbox -PathType Leaf
$checks.python_available = [bool](Get-Command python -ErrorAction SilentlyContinue)
$checks.ssh_available = [bool](Get-Command ssh -ErrorAction SilentlyContinue)
$checks.scp_available = [bool](Get-Command scp -ErrorAction SilentlyContinue)

$hostResult = Invoke-StudyNative -Command 'w32tm' -Arguments @('/query', '/status')
$hostStatus = $hostResult.output
$hostStatusExit = $hostResult.exit_code
$hostText = $hostStatus -join "`n"
$leap = [regex]::Match($hostText, '(?m)^Leap Indicator:\s*(\d+)')
$stratum = [regex]::Match($hostText, '(?m)^Stratum:\s*(\d+)')
$checks.host_time_synchronized = ($hostStatusExit -eq 0 -and $leap.Success -and
    $stratum.Success -and [int]$leap.Groups[1].Value -eq 0 -and
    [int]$stratum.Groups[1].Value -ge 1 -and [int]$stratum.Groups[1].Value -le 15)
$details.host_time_status = $hostStatus

$driveRoot = [System.IO.Path]::GetPathRoot($projectRoot)
$driveInfo = [System.IO.DriveInfo]::new($driveRoot)
$details.free_gib = [math]::Round($driveInfo.AvailableFreeSpace / 1GB, 2)
$checks.free_space = $details.free_gib -ge $MinimumFreeGiB

$checks.client_powered_off = $false
$checks.peer_running = $false
$checks.baseline_snapshot_present = $false
if ($checks.vbox_available) {
    $clientResult = Invoke-StudyNative -Command $vbox -Arguments @('showvminfo', $ClientVm, '--machinereadable')
    $peerResult = Invoke-StudyNative -Command $vbox -Arguments @('showvminfo', $PeerVm, '--machinereadable')
    $clientInfo = $clientResult.output
    $clientExit = $clientResult.exit_code
    $peerInfo = $peerResult.output
    $peerExit = $peerResult.exit_code
    $details.client_vbox_exit = $clientExit
    $details.peer_vbox_exit = $peerExit
    $checks.client_powered_off = ($clientExit -eq 0 -and ($clientInfo -join "`n") -match '(?m)^VMState="poweroff"$')
    $checks.peer_running = ($peerExit -eq 0 -and ($peerInfo -join "`n") -match '(?m)^VMState="running"$')
    if ($clientExit -eq 0) {
        $snapshotResult = Invoke-StudyNative -Command $vbox -Arguments @('snapshot', $ClientVm, 'list', '--machinereadable')
        $checks.baseline_snapshot_present = ($snapshotResult.exit_code -eq 0 -and
            ($snapshotResult.output -join "`n").Contains($baseline.new_baseline_uuid))
    }
}

$checks.peer_ssh_and_underlay = $false
if ($checks.ssh_available -and $checks.peer_running) {
    $remote = "$PeerUser@$PeerHost"
    $sshResult = Invoke-StudyNative -Command 'ssh' -Arguments @('-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', $remote, 'ip -o -4 address show dev enp0s9')
    $details.peer_ssh_exit = $sshResult.exit_code
    $checks.peer_ssh_and_underlay = ($sshResult.exit_code -eq 0 -and
        ($sshResult.output -join ' ') -match '192[.]168[.]56[.]20/24')
}

$scriptNames = @(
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
$scriptHashes = [ordered]@{}
foreach ($name in $scriptNames) {
    $path = Join-Path $PSScriptRoot $name
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        $scriptHashes[$name] = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}
$checks.script_inventory_complete = $scriptHashes.Count -eq $scriptNames.Count
$details.script_sha256 = $scriptHashes
$protocolPath = Join-Path $projectRoot 'docs\formal-linux-protocol-v1.md'
$checks.protocol_present = Test-Path -LiteralPath $protocolPath -PathType Leaf
$details.protocol_sha256 = if ($checks.protocol_present) {
    (Get-FileHash -LiteralPath $protocolPath -Algorithm SHA256).Hash.ToLowerInvariant()
} else { $null }
$amendmentNames = @('formal-linux-amendment-20261109-s2-id.md', 'formal-linux-amendment-20261110-lifecycle-tools.md', 'formal-linux-amendment-20261110-s2-capture.md', 'formal-linux-amendment-20261110-apt-mirror.md', 'formal-linux-amendment-20261110-s4b-capture.md')
$amendmentHashes = [ordered]@{}
foreach ($name in $amendmentNames) {
    $path = Join-Path $projectRoot "docs\$name"
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        $amendmentHashes[$name] = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}
$checks.amendment_inventory_complete = $amendmentHashes.Count -eq $amendmentNames.Count
$details.amendment_sha256 = $amendmentHashes
$ready = @($checks.Values | Where-Object { -not $_ }).Count -eq 0
$outDir = Join-Path $projectRoot 'results\formal-preflight'
New-Item -ItemType Directory -Path $outDir -Force | Out-Null
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
$outPath = Join-Path $outDir "preflight-$stamp.json"
[ordered]@{
    created_utc = (Get-Date).ToUniversalTime().ToString('o')
    client_vm = $ClientVm
    peer_vm = $PeerVm
    baseline_record = $baselinePath
    baseline_name = $baseline.new_baseline_name
    baseline_uuid = $baseline.new_baseline_uuid
    minimum_free_gib = $MinimumFreeGiB
    checks = $checks
    details = $details
    ready_for_first_formal_run = $ready
    note = 'Read-only host preflight with recorded guest APT-freeze requirement. It does not replace per-run clock, logging and evidence checks.'
} | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $outPath -Encoding UTF8
Write-Host "Formal preflight record: $outPath"
Write-Host "Checks: $(@($checks.Values | Where-Object { $_ }).Count)/$($checks.Count) passed; ready: $ready"
if (-not $ready) {
    Write-Host ('Failed: ' + ((@($checks.Keys | Where-Object { -not $checks[$_] })) -join ', '))
    exit 1
}
