param(
    [Parameter(Mandatory)][ValidateSet('S3','S4a','S4b','S5a','S5b')][string]$Scenario,
    [Parameter(Mandatory)][ValidateRange(1,4)][int]$Replicate,
    [Parameter(Mandatory)][string]$PeerManifest,
    [string]$PeerHost = '192.168.56.20',
    [string]$PeerVmName = 'Ubuntu_24.04_VB_LinuxVMImages.COM',
    [string]$PeerUser = 'ubuntu',
    [string]$VmName = 'WGCleanENV',
    [string]$VmHost = '192.168.56.10',
    [string]$VmUser = 'ubuntu',
    [string]$BaselineSnapshot = 'baseline-pre-wireguard-v3-frozen-apt'
)

$ErrorActionPreference = 'Stop'
if ($Replicate -eq 4 -and $Scenario -ne 'S4b') {
    throw 'Lifecycle replicate 04 is reserved for the documented S4b replacement.'
}
$RunId = 'linux-{0}-{1:D2}' -f $Scenario, $Replicate
$ObserveSeconds = 60
if ($VmName -notmatch '^[A-Za-z0-9_.-]+$' -or
    $VmHost -notmatch '^[A-Za-z0-9.-]+$' -or
    $VmUser -notmatch '^[A-Za-z0-9_-]+$' -or
    $PeerHost -notmatch '^[A-Za-z0-9.-]+$' -or
    $PeerVmName -notmatch '^[A-Za-z0-9_.-]+$' -or
    $PeerUser -notmatch '^[A-Za-z0-9_-]+$') {
    throw 'Invalid run ID, VM name, host, or user.'
}
$peerPath = (Resolve-Path -LiteralPath $PeerManifest -ErrorAction Stop).Path
$peerRecord = Get-Content -LiteralPath $peerPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($peerRecord.role -ne 'wireguard_peer' -or
    $peerRecord.hostonly_ip -ne '192.168.56.20/24' -or
    $peerRecord.peer_public_key -notmatch '^[A-Za-z0-9+/]{43}=$') {
    throw 'Peer manifest does not describe the prepared host-only WireGuard peer.'
}
$vbox = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
$projectRoot = Split-Path -Parent $PSScriptRoot
$runDir = Join-Path $projectRoot "results\lifecycle-study\$RunId"
$preLiveRunId = "$RunId-pre"
$postLiveRunId = "$RunId-post"
$preLiveDir = Join-Path $projectRoot "vm-data\wg-live-$preLiveRunId"
$postLiveDir = Join-Path $projectRoot "vm-data\wg-live-$postLiveRunId"
$preExportDir = Join-Path $projectRoot "vm-data\wg-pilot-$preLiveRunId"
$postExportDir = Join-Path $projectRoot "vm-data\wg-pilot-$postLiveRunId"
foreach ($path in @($runDir, $preLiveDir, $postLiveDir, $preExportDir, $postExportDir)) {
    if (Test-Path -LiteralPath $path) { throw "Existing output would be reused: $path" }
}

function Get-StudyVmState {
    param([string]$Name)
    $info = & $vbox showvminfo $Name --machinereadable 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "Cannot inspect $Name. Run from the Windows account that owns VirtualBox. $info"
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

function Wait-StudyBootChange {
    param([string]$Remote, [string]$OldBootId)
    for ($attempt = 0; $attempt -lt 120; $attempt++) {
        Start-Sleep -Seconds 2
        $priorPreference = $ErrorActionPreference
        try {
            # A reboot closes SSH until the guest returns. Windows PowerShell
            # otherwise promotes that expected native stderr to a terminating error.
            $ErrorActionPreference = 'Continue'
            $newBootId = @(& ssh -o BatchMode=yes -o ConnectTimeout=3 $Remote 'cat /proc/sys/kernel/random/boot_id' 2>$null)
        } finally {
            $ErrorActionPreference = $priorPreference
        }
        if ($LASTEXITCODE -eq 0 -and $newBootId.Count -eq 1 -and
            $newBootId[0].Trim() -match '^[0-9a-fA-F-]{36}$' -and
            $newBootId[0].Trim() -ne $OldBootId) {
            return $newBootId[0].Trim()
        }
    }
    throw 'The client did not return with a new boot ID within four minutes.'
}

function Wait-StudyPoweroff {
    param([string]$Name, [string]$Reason)
    for ($attempt = 0; $attempt -lt 60; $attempt++) {
        try {
            if ((Get-StudyVmState -Name $Name) -eq 'poweroff') {
                Start-Sleep -Seconds 10  # Allow the VirtualBox runtime lock to clear.
                return
            }
        } catch {
            # VBoxManage may be unable to lock the VM while it is stopping.
        }
        Start-Sleep -Seconds 2
    }
    throw "$Reason did not reach a stable poweroff state within two minutes."
}

if ((Get-StudyVmState -Name $VmName) -ne 'poweroff') {
    throw 'Shut down the client normally before this runner restores the baseline.'
}
$peerVmState = Get-StudyVmState -Name $PeerVmName
if ($peerVmState -eq 'poweroff') {
    Write-Host "Booting peer VM $PeerVmName before touching the client baseline."
    & $vbox startvm $PeerVmName --type gui
    if ($LASTEXITCODE -ne 0) { throw 'Peer VM did not start; no lifecycle run was started.' }
} elseif ($peerVmState -ne 'running') {
    throw "Peer VM is $peerVmState; it must be powered off or running."
}
Wait-StudySsh -Address $PeerHost
$peerRemotePreflight = "$PeerUser@$PeerHost"
$peerNetwork = @(& ssh $peerRemotePreflight 'ip -o -4 address show dev enp0s9')
if ($LASTEXITCODE -ne 0 -or
    ($peerNetwork -join ' ') -notmatch '192[.]168[.]56[.]20/24') {
    throw 'Peer host-only address does not match the recorded peer manifest; no lifecycle run was started.'
}
$clockScript = Join-Path $PSScriptRoot 'measure_linux_study_clock_session.py'
$captureScript = Join-Path $PSScriptRoot 'Invoke-LinuxRehearsalCapture.ps1'
$liveScript = Join-Path $PSScriptRoot 'Get-UbuntuLive.ps1'
$pilotScript = Join-Path $PSScriptRoot 'Get-UbuntuPilot.ps1'
Write-Host "Restoring $BaselineSnapshot, then booting $VmName for $RunId."
& $vbox snapshot $VmName restore $BaselineSnapshot
if ($LASTEXITCODE -ne 0) { throw 'Baseline restore failed; no lifecycle run was started.' }
& $vbox startvm $VmName --type gui
if ($LASTEXITCODE -ne 0) { throw 'VM start failed; no lifecycle run was started.' }
Wait-StudySsh -Address $VmHost
Write-Host 'Allowing 120 seconds for the restored guest clock and services to settle.'
Start-Sleep -Seconds 120

$captureStarted = $false
$captureSegment = 'Main'
$peerWorkloadStarted = $false
try {
    & $captureScript -Phase Start -Scenario $Scenario -RunId $RunId -VmName $VmName
    if ($LASTEXITCODE -ne 0) { throw 'NIC capture helper failed to start.' }
    $captureStarted = $true
    $clockBefore = Join-Path $runDir 'clock-before.json'
    & python $clockScript --host $VmHost --user $VmUser --output $clockBefore
    if ($LASTEXITCODE -ne 0) { throw 'Pre-observation clock measurement failed.' }
    $peerClockBefore = Join-Path $runDir 'peer-clock-before.json'
    & python $clockScript --host $PeerHost --user $PeerUser --output $peerClockBefore
    if ($LASTEXITCODE -ne 0) { throw 'Pre-observation peer clock measurement failed.' }
    $setupScript = Join-Path $PSScriptRoot 'Setup-LinuxStudyClientS0.sh'
    $remote = "$VmUser@$VmHost"
    $remoteSetup = "/tmp/wg-client-s0-setup-$RunId.sh"
    $remoteRecord = "/tmp/wg-client-s0-$RunId.json"
    $setupHash = (Get-FileHash -LiteralPath $setupScript -Algorithm SHA256).Hash.ToLowerInvariant()
    $peerManifestHash = (Get-FileHash -LiteralPath $peerPath -Algorithm SHA256).Hash.ToLowerInvariant()
    & scp $setupScript "${remote}:$remoteSetup"
    if ($LASTEXITCODE -ne 0) { throw 'Could not copy S0 setup script.' }
    $observationStart = (Get-Date).ToUniversalTime().ToString('o')
    & ssh -tt $remote "sudo bash $remoteSetup $($peerRecord.peer_public_key) $remoteRecord"
    if ($LASTEXITCODE -ne 0) { throw 'S0 client setup failed.' }
    $localSetup = Join-Path $runDir 'client-setup.json'
    & scp -p "${remote}:$remoteRecord" $localSetup
    if ($LASTEXITCODE -ne 0) { throw 'Could not copy S0 public setup record.' }
    $setupRecord = Get-Content -LiteralPath $localSetup -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($setupRecord.scenario_id -ne 'S0' -or
        $setupRecord.peer_public_key -ne $peerRecord.peer_public_key -or
        $setupRecord.client_wg_interface_present -ne $false) {
        throw 'S0 setup record does not match the peer or inactive-tunnel condition.'
    }
    & ssh $remote 'ping -c 2 -W 1 192.168.56.20'
    if ($LASTEXITCODE -ne 0) { throw 'Client cannot reach the peer host-only address.' }
    $peerRemote = "$PeerUser@$PeerHost"
    $peerActiveScript = Join-Path $PSScriptRoot 'Activate-LinuxStudyPeer.sh'
    $remotePeerActiveScript = "/tmp/wg-peer-active-setup-$RunId.sh"
    $remotePeerActiveRecord = "/tmp/wg-peer-active-$RunId.json"
    & scp $peerActiveScript "${peerRemote}:$remotePeerActiveScript"
    if ($LASTEXITCODE -ne 0) { throw 'Could not copy peer activation script.' }
    & ssh -tt $peerRemote "sudo bash $remotePeerActiveScript $($setupRecord.client_public_key) $remotePeerActiveRecord"
    if ($LASTEXITCODE -ne 0) { throw 'Peer activation failed.' }
    $localPeerActive = Join-Path $runDir 'peer-activation.json'
    & scp -p "${peerRemote}:$remotePeerActiveRecord" $localPeerActive
    if ($LASTEXITCODE -ne 0) { throw 'Could not copy peer activation record.' }
    $peerActivation = Get-Content -LiteralPath $localPeerActive -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($peerActivation.client_public_key -ne $setupRecord.client_public_key -or
        $peerActivation.peer_public_key -ne $peerRecord.peer_public_key) {
        throw 'Peer activation has unexpected public identifiers.'
    }
    $clientS1Script = Join-Path $PSScriptRoot 'Start-LinuxStudyClientS1.sh'
    $remoteClientS1Script = "/tmp/wg-client-s1-start-$RunId.sh"
    $remoteClientS1Record = "/tmp/wg-client-s1-$RunId.json"
    & scp $clientS1Script "${remote}:$remoteClientS1Script"
    if ($LASTEXITCODE -ne 0) { throw 'Could not copy client S1 activation script.' }
    & ssh -tt $remote "sudo bash $remoteClientS1Script $remoteClientS1Record"
    if ($LASTEXITCODE -ne 0) { throw 'Client S1 activation or handshake failed.' }
    $localClientS1 = Join-Path $runDir 'client-handshake.json'
    & scp -p "${remote}:$remoteClientS1Record" $localClientS1
    if ($LASTEXITCODE -ne 0) { throw 'Could not copy client S1 handshake record.' }
    $clientHandshake = Get-Content -LiteralPath $localClientS1 -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($clientHandshake.client_public_key -ne $setupRecord.client_public_key -or
        $clientHandshake.latest_handshakes -notmatch '[1-9][0-9]{9}') {
        throw 'Client S1 handshake record did not match this run.'
    }
    $workloadServer = Join-Path $PSScriptRoot 'peer_linux_study_workload.py'
    $workloadControl = Join-Path $PSScriptRoot 'Control-LinuxStudyPeerWorkload.sh'
    $remoteWorkloadServer = "/tmp/wg-peer-workload-server-$RunId.py"
    $remoteWorkloadControl = "/tmp/wg-peer-workload-control-$RunId.sh"
    $workloadServerHash = (Get-FileHash -LiteralPath $workloadServer -Algorithm SHA256).Hash.ToLowerInvariant()
    $workloadControlHash = (Get-FileHash -LiteralPath $workloadControl -Algorithm SHA256).Hash.ToLowerInvariant()
    & scp $workloadServer $workloadControl "${peerRemote}:/tmp/"
    if ($LASTEXITCODE -ne 0) { throw 'Could not copy peer workload scripts.' }
    # SCP with two sources retains their original basenames in /tmp.
    $remoteWorkloadServer = '/tmp/peer_linux_study_workload.py'
    $remoteWorkloadControl = '/tmp/Control-LinuxStudyPeerWorkload.sh'
    & ssh $peerRemote "bash $remoteWorkloadControl start $RunId $remoteWorkloadServer"
    if ($LASTEXITCODE -ne 0) { throw 'Peer HTTP/DNS witness did not become ready.' }
    $peerWorkloadStarted = $true
    $clientS2Script = Join-Path $PSScriptRoot 'Run-LinuxStudyClientS2.sh'
    $clientS2Hash = (Get-FileHash -LiteralPath $clientS2Script -Algorithm SHA256).Hash.ToLowerInvariant()
    $remoteClientS2Script = "/tmp/wg-client-s2-workload-$RunId.sh"
    $remoteClientS2Record = "/tmp/wg-client-s2-$RunId.json"
    & scp $clientS2Script "${remote}:$remoteClientS2Script"
    if ($LASTEXITCODE -ne 0) { throw 'Could not copy client S2 workload script.' }
    & ssh $remote "bash $remoteClientS2Script $remoteClientS2Record"
    if ($LASTEXITCODE -ne 0) { throw 'Client HTTP/DNS workload failed.' }
    $localClientS2 = Join-Path $runDir 'client-workload.json'
    & scp -p "${remote}:$remoteClientS2Record" $localClientS2
    if ($LASTEXITCODE -ne 0) { throw 'Could not copy client S2 workload record.' }
    Write-Host "S2 HTTP/DNS workload recorded; observing for $ObserveSeconds seconds."
    Start-Sleep -Seconds $ObserveSeconds
    $observationEnd = (Get-Date).ToUniversalTime().ToString('o')
    & ssh $peerRemote "bash $remoteWorkloadControl stop $RunId"
    if ($LASTEXITCODE -ne 0) { throw 'Could not stop and summarize the peer workload witness.' }
    $peerWorkloadStarted = $false
    $peerGroundTruth = Join-Path $runDir "wg-peer-$RunId"
    & scp -p -r "${peerRemote}:/tmp/wg-peer-$RunId" $runDir
    if ($LASTEXITCODE -ne 0) { throw 'Could not copy peer application ground truth.' }
    $clientWorkload = Get-Content -LiteralPath $localClientS2 -Raw -Encoding UTF8 | ConvertFrom-Json
    $peerSummary = Get-Content -LiteralPath (Join-Path $peerGroundTruth 'summary.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($clientWorkload.http_response_bytes -ne $peerSummary.workload_bytes -or
        $clientWorkload.http_payload_sha256 -ne $peerSummary.workload_sha256 -or
        $peerSummary.counts.http_get -ne 1 -or
        $peerSummary.counts.dns_query -ne 1) {
        throw 'Client workload and independent peer ground truth disagree.'
    }
    $peerStateScript = Join-Path $PSScriptRoot 'Collect-LinuxStudyPeerState.sh'
    $remotePeerStateScript = "/tmp/wg-peer-state-collect-$RunId.sh"
    $remotePeerStateRecord = "/tmp/wg-peer-state-$RunId.json"
    & scp $peerStateScript "${peerRemote}:$remotePeerStateScript"
    if ($LASTEXITCODE -ne 0) { throw 'Could not copy peer state collector.' }
    & ssh -tt $peerRemote "sudo bash $remotePeerStateScript $remotePeerStateRecord"
    if ($LASTEXITCODE -ne 0) { throw 'Peer state collection failed.' }
    $localPeerState = Join-Path $runDir 'peer-state.json'
    & scp -p "${peerRemote}:$remotePeerStateRecord" $localPeerState
    if ($LASTEXITCODE -ne 0) { throw 'Could not copy peer state record.' }
    & $liveScript -VmHost $VmHost -VmUser $VmUser -RunId $preLiveRunId
    if ($LASTEXITCODE -ne 0) { throw 'Pre-action live collection failed.' }
    & $pilotScript -VmHost $VmHost -VmUser $VmUser -RunId $preLiveRunId
    if ($LASTEXITCODE -ne 0) { throw 'Pre-action sanitized export failed.' }
    $preBootId = @(& ssh $remote 'cat /proc/sys/kernel/random/boot_id')
    if ($LASTEXITCODE -ne 0 -or $preBootId.Count -ne 1) { throw 'Could not record pre-action client boot ID.' }
    $preBootId = $preBootId[0].Trim()
    $actionPath = Join-Path $runDir 'lifecycle-action.json'
    if ($Scenario -in @('S3','S5a','S5b')) {
        $actionScript = Join-Path $PSScriptRoot 'apply_linux_lifecycle_action.py'
        $remoteActionScript = "/tmp/wg-lifecycle-action-$RunId.py"
        $remoteActionRecord = "/tmp/wg-lifecycle-action-$RunId.json"
        & scp $actionScript "${remote}:$remoteActionScript"
        if ($LASTEXITCODE -ne 0) { throw 'Could not copy the lifecycle action script.' }
        & ssh -tt $remote "sudo python3 $remoteActionScript $Scenario $remoteActionRecord"
        $actionExit = $LASTEXITCODE
        & scp -p "${remote}:$remoteActionRecord" $actionPath
        if ($LASTEXITCODE -ne 0) { throw 'Could not copy the lifecycle action record.' }
        if ($Scenario -eq 'S5b') {
            & scp -p "${remote}:/tmp/wg-lifecycle-action-$RunId.apt.log" (Join-Path $runDir 'apt-purge.log')
            if ($LASTEXITCODE -ne 0) { throw 'Could not copy the package-purge log.' }
        }
        $actionRecord = Get-Content -LiteralPath $actionPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($actionExit -ne 0 -or $actionRecord.success -ne $true -or
            $actionRecord.scenario_id -ne $Scenario -or $actionRecord.before.boot_id -ne $preBootId) {
            throw 'The lifecycle action failed or its record does not match this run.'
        }
        Write-Host "$Scenario action recorded; observing for 60 seconds."
        Start-Sleep -Seconds 60
    } else {
        $actionStartUtc = (Get-Date).ToUniversalTime().ToString('o')
        if ($Scenario -eq 'S4a') {
            $priorPreference = $ErrorActionPreference
            try {
                $ErrorActionPreference = 'Continue'
                $rebootOutput = @(& ssh -tt $remote 'sudo systemctl reboot' 2>&1 | ForEach-Object { $_.ToString() })
            } finally {
                $ErrorActionPreference = $priorPreference
            }
            $rebootOutput | Set-Content -LiteralPath (Join-Path $runDir 'reboot-command.txt') -Encoding UTF8
        } else {
            & $vbox controlvm $VmName poweroff
            if ($LASTEXITCODE -ne 0) { throw 'The declared VirtualBox poweroff failed.' }
            Wait-StudyPoweroff -Name $VmName -Reason 'The declared abrupt stop'
            & $captureScript -Phase FinalizeStopped -Scenario $Scenario -RunId $RunId -VmName $VmName
            $captureStarted = $false
            # VirtualBox retains nictracefile2 across a poweroff. Starting the VM
            # reopens that path and truncates the completed main capture, even
            # though the next trace is assigned a different file afterward.
            $mainPcap = Join-Path $runDir 'outer.pcap'
            $preservedMainPcap = Join-Path $runDir 'outer-before-restart.pcap'
            $mainCapturePath = Join-Path $runDir 'capture.json'
            $mainCapture = Get-Content -LiteralPath $mainCapturePath -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($mainCapture.status -ne 'trace_collected' -or $mainCapture.pcap_path -ne 'outer.pcap' -or
                -not (Test-Path -LiteralPath $mainPcap -PathType Leaf) -or
                (Test-Path -LiteralPath $preservedMainPcap) -or
                (Get-Item -LiteralPath $mainPcap).Length -ne [int64]$mainCapture.pcap_bytes -or
                (Get-FileHash -LiteralPath $mainPcap -Algorithm SHA256).Hash.ToLowerInvariant() -ne $mainCapture.pcap_sha256) {
                throw 'The completed S4b main capture cannot be preserved before restart.'
            }
            Copy-Item -LiteralPath $mainPcap -Destination $preservedMainPcap -ErrorAction Stop
            if ((Get-Item -LiteralPath $preservedMainPcap).Length -ne [int64]$mainCapture.pcap_bytes -or
                (Get-FileHash -LiteralPath $preservedMainPcap -Algorithm SHA256).Hash.ToLowerInvariant() -ne $mainCapture.pcap_sha256) {
                throw 'The S4b main capture copy differs from the finalized trace.'
            }
            $mainCapture.pcap_path = 'outer-before-restart.pcap'
            $mainCapture | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $mainCapturePath -Encoding UTF8
            & $vbox startvm $VmName --type gui
            if ($LASTEXITCODE -ne 0) { throw 'Client did not restart after the declared abrupt stop.' }
            & $captureScript -Phase Start -Scenario $Scenario -RunId $RunId -VmName $VmName -Segment AfterRestart
            $captureSegment = 'AfterRestart'
            $captureStarted = $true
        }
        $newBootId = Wait-StudyBootChange -Remote $remote -OldBootId $preBootId
        $sshReturnedUtc = (Get-Date).ToUniversalTime().ToString('o')
        Write-Host 'Client returned with a new boot ID; settling 120 seconds, then observing 60 seconds.'
        Start-Sleep -Seconds 120
        Start-Sleep -Seconds 60
        [ordered]@{
            scenario_id = $Scenario
            success = $true
            started_utc = $actionStartUtc
            ssh_returned_utc = $sshReturnedUtc
            ended_utc = (Get-Date).ToUniversalTime().ToString('o')
            method = if ($Scenario -eq 'S4a') { 'sudo systemctl reboot' } else { 'VBoxManage controlvm poweroff; startvm' }
            before_boot_id = $preBootId
            after_boot_id = $newBootId
            note = 'The S4b pre-restart PCAP was finalized after poweroff; its post-restart PCAP is separate.'
        } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $actionPath -Encoding UTF8
    }
    $postActionObservationEnd = (Get-Date).ToUniversalTime().ToString('o')
    & $liveScript -VmHost $VmHost -VmUser $VmUser -RunId $postLiveRunId
    if ($LASTEXITCODE -ne 0) { throw 'Post-action live collection failed.' }
    & $pilotScript -VmHost $VmHost -VmUser $VmUser -RunId $postLiveRunId
    if ($LASTEXITCODE -ne 0) { throw 'Post-action sanitized export failed.' }
    $clockAfter = Join-Path $runDir 'clock-after.json'
    & python $clockScript --host $VmHost --user $VmUser --output $clockAfter
    if ($LASTEXITCODE -ne 0) { throw 'Post-observation clock measurement failed.' }
    $peerClockAfter = Join-Path $runDir 'peer-clock-after.json'
    & python $clockScript --host $PeerHost --user $PeerUser --output $peerClockAfter
    if ($LASTEXITCODE -ne 0) { throw 'Post-observation peer clock measurement failed.' }
    & $captureScript -Phase Stop -Scenario $Scenario -RunId $RunId -VmName $VmName -Segment $captureSegment
    if ($LASTEXITCODE -ne 0) { throw 'NIC capture helper failed to stop.' }
    $captureStarted = $false
    Add-Content -LiteralPath (Join-Path $runDir 'run-notes.md') -Encoding UTF8 -Value @(
        ""
        "- Observation start UTC: $observationStart"
        "- Observation end UTC: $observationEnd"
        "- Peer manifest: $peerPath"
        "- Peer manifest SHA-256: $peerManifestHash"
        "- S0 setup script SHA-256: $setupHash"
        "- Public client setup record: $localSetup"
        "- Client handshake record: $localClientS1"
        "- Peer activation record: $localPeerActive"
        "- Peer state record: $localPeerState"
        "- Peer application ground truth: $peerGroundTruth"
        "- Peer workload server SHA-256: $workloadServerHash"
        "- Peer workload control SHA-256: $workloadControlHash"
        "- Client workload script SHA-256: $clientS2Hash"
        "- Client workload record: $localClientS2"
        "- Pre-action live evidence: $preLiveDir"
        "- Post-action live evidence: $postLiveDir"
        "- Pre-action sanitized export: $preExportDir"
        "- Post-action sanitized export: $postExportDir"
        "- Lifecycle action record: $actionPath"
        "- Post-action observation end UTC: $postActionObservationEnd"
        "- Clock before: $clockBefore"
        "- Clock after: $clockAfter"
        "- Peer clock before: $peerClockBefore"
        "- Peer clock after: $peerClockAfter"
    )
    Write-Host 'Requesting a normal ACPI shutdown before the post-run snapshot.'
    & $vbox controlvm $VmName acpipowerbutton
    if ($LASTEXITCODE -ne 0) { throw 'ACPI shutdown request failed; leave the VM state intact.' }
    Wait-StudyPoweroff -Name $VmName -Reason 'The normal client shutdown'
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
    $verification = Join-Path $runDir 'verification.json'
    & python (Join-Path $PSScriptRoot 'verify_linux_lifecycle.py') $RunId --output $verification
    if ($LASTEXITCODE -ne 0) { throw "$Scenario evidence verification failed; inspect $verification." }
    Write-Host "$Scenario collection and post snapshot complete: $runDir"
} catch {
    $message = $_.Exception.Message
    if (Test-Path -LiteralPath $runDir) {
        Add-Content -LiteralPath (Join-Path $runDir 'run-notes.md') -Encoding UTF8 -Value @(
            ""
            "- Runner error UTC: $((Get-Date).ToUniversalTime().ToString('o'))"
            "- Runner error: $message"
        )
    }
    if ($peerWorkloadStarted) {
        try {
            & ssh $peerRemote "bash $remoteWorkloadControl stop $RunId"
        } catch {
            Write-Warning "Could not stop the peer workload automatically: $($_.Exception.Message)"
        }
    }
    if ($captureStarted) {
        try {
            & $captureScript -Phase Stop -Scenario $Scenario -RunId $RunId -VmName $VmName -Segment $captureSegment
        } catch {
            Write-Warning "Could not stop NIC trace automatically: $($_.Exception.Message)"
        }
    }
    throw
}
