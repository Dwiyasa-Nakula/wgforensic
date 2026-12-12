# Install one Windows OpenSSH public identity on the two disposable lab VMs.
# The private key stays under the invoking Windows user's .ssh directory.
param(
    [string]$ClientHost = '192.168.56.10',
    [string]$PeerHost = '192.168.56.20',
    [string]$VmUser = 'ubuntu',
    [string]$ClientVmName = 'WGCleanENV',
    [string]$PeerVmName = 'Ubuntu_24.04_VB_LinuxVMImages.COM',
    [string]$BaselineV1 = 'baseline-pre-wireguard-v1',
    [string]$BaselineV2 = 'baseline-pre-wireguard-v2'
)

$ErrorActionPreference = 'Stop'
foreach ($value in @($ClientHost, $PeerHost, $VmUser)) {
    if ($value -notmatch '^[A-Za-z0-9.-]+$') { throw 'Unexpected SSH host or user.' }
}
foreach ($value in @($ClientVmName, $PeerVmName, $BaselineV1, $BaselineV2)) {
    if ($value -notmatch '^[A-Za-z0-9_.-]+$') { throw 'Unexpected VM or snapshot name.' }
}
$vbox = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
$projectRoot = Split-Path -Parent $PSScriptRoot
$rehearsal = Join-Path $projectRoot 'results\lifecycle-rehearsal\rehearsal-S2-02\verification.json'
$recordPath = Join-Path $projectRoot 'results\lifecycle-rehearsal\ssh-baseline-v2.json'
if (Test-Path -LiteralPath $recordPath) { throw 'The SSH baseline v2 record already exists; inspect it before retrying.' }
$verified = Get-Content -LiteralPath $rehearsal -Raw -Encoding UTF8 | ConvertFrom-Json
if ($verified.all_checks_passed -ne $true -or
    $verified.post_snapshot_uuid -ne 'fe82592e-ab4a-4ca5-ada1-bf78c2347150') {
    throw 'The S2 post snapshot is not verified; do not restore the client.'
}
function Get-StudyVmState {
    param([string]$Name)
    $info = @(& $vbox showvminfo $Name --machinereadable 2>&1)
    if ($LASTEXITCODE -ne 0) { throw "Cannot inspect $Name. $info" }
    $line = @($info | Where-Object { $_ -match '^VMState=' } | Select-Object -First 1)
    if ($line.Count -ne 1) { throw "Missing VMState for $Name." }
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
if ((Get-StudyVmState -Name $ClientVmName) -ne 'poweroff') {
    throw 'Power off the client normally before creating a new baseline.'
}
$snapshotList = @(& $vbox snapshot $ClientVmName list --machinereadable 2>&1)
if ($LASTEXITCODE -ne 0 -or
    ($snapshotList -join "`n") -notmatch '188b79d2-3e7b-47c5-a382-2af1aa72e41f' -or
    ($snapshotList -join "`n") -notmatch 'fe82592e-ab4a-4ca5-ada1-bf78c2347150' -or
    ($snapshotList -join "`n") -match [regex]::Escape($BaselineV2)) {
    throw 'Required v1/S2 snapshots are missing, or baseline v2 already exists.'
}
$profilePath = [Environment]::GetFolderPath('UserProfile')
$sshDir = Join-Path $profilePath '.ssh'
$keyPath = Join-Path $sshDir 'id_ed25519'
$publicPath = "$keyPath.pub"
New-Item -ItemType Directory -Path $sshDir -Force | Out-Null
if (-not (Test-Path -LiteralPath $keyPath -PathType Leaf)) {
    Write-Host "Creating a default Ed25519 SSH key in $sshDir."
    Write-Host 'At the passphrase prompts, press Enter twice for passwordless lab automation, or use your preferred passphrase with an unlocked SSH agent.'
    & ssh-keygen -t ed25519 -f $keyPath -C 'wg-study-lab'
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $keyPath -PathType Leaf)) {
        throw 'SSH key generation failed.'
    }
} else {
    Write-Host "Using the existing default Ed25519 identity at $keyPath; it will not be overwritten."
}
if (-not (Test-Path -LiteralPath $publicPath -PathType Leaf)) {
    $derived = & ssh-keygen -y -f $keyPath
    if ($LASTEXITCODE -ne 0 -or @($derived).Count -ne 1) { throw 'Could not derive the public identity.' }
    $derived | Set-Content -LiteralPath $publicPath -Encoding Ascii
}
$publicKey = (Get-Content -LiteralPath $publicPath -Raw -Encoding Ascii).Trim()
if ($publicKey -notmatch '^ssh-ed25519 [A-Za-z0-9+/=]+(?: .*)?$') {
    throw 'The default public identity is not Ed25519.'
}
$fingerprintLines = @(& ssh-keygen -lf $publicPath 2>&1)
$fingerprintExit = $LASTEXITCODE
$fingerprintText = $fingerprintLines -join ' '
if ($fingerprintExit -ne 0 -or $fingerprintText -notmatch 'SHA256:([A-Za-z0-9+/=]+)') {
    throw "Could not fingerprint the public identity (ssh-keygen exit $fingerprintExit)."
}
$fingerprint = 'SHA256:' + $Matches[1]
$remoteInstall = 'umask 077; mkdir -p ~/.ssh; chmod 700 ~/.ssh; touch ~/.ssh/authorized_keys; chmod 600 ~/.ssh/authorized_keys; grep -Fqx -f /tmp/wg-study-import.pub ~/.ssh/authorized_keys || cat /tmp/wg-study-import.pub >> ~/.ssh/authorized_keys; rm /tmp/wg-study-import.pub'
$peerState = Get-StudyVmState -Name $PeerVmName
if ($peerState -eq 'poweroff') {
    & $vbox startvm $PeerVmName --type gui
    if ($LASTEXITCODE -ne 0) { throw 'The peer VM did not boot.' }
} elseif ($peerState -ne 'running') {
    throw "The peer VM is $peerState; it must be powered off or running."
}
Wait-StudySsh -Address $PeerHost
$checks = @()
function Install-StudyPublicKey {
    param([string]$Address)
    $remote = "$VmUser@$Address"
    Write-Host "Installing the public identity on $remote; enter the VM password in this terminal if asked."
    & scp -o IdentitiesOnly=yes -i $keyPath $publicPath "${remote}:/tmp/wg-study-import.pub"
    if ($LASTEXITCODE -ne 0) { throw "Could not copy the public identity to $remote." }
    & ssh -o IdentitiesOnly=yes -i $keyPath $remote $remoteInstall
    if ($LASTEXITCODE -ne 0) { throw "Public-key installation failed on $remote." }
    $probe = @(& ssh -o BatchMode=yes -o IdentitiesOnly=yes -i $keyPath $remote 'printf WG_STUDY_SSH_READY')
    if ($LASTEXITCODE -ne 0 -or ($probe -join '') -ne 'WG_STUDY_SSH_READY') {
        throw "Noninteractive SSH verification failed on $remote. If your key has a passphrase, unlock it in ssh-agent before retrying."
    }
    $script:checks += [ordered]@{remote=$remote; passwordless_login_verified=$true}
    Write-Host "Passwordless SSH verified: $remote"
}
Install-StudyPublicKey -Address $PeerHost
Write-Host "Restoring $BaselineV1 to create a new client baseline that includes SSH access."
& $vbox snapshot $ClientVmName restore $BaselineV1
if ($LASTEXITCODE -ne 0) { throw 'Restoring the clean v1 baseline failed.' }
& $vbox startvm $ClientVmName --type gui
if ($LASTEXITCODE -ne 0) { throw 'Starting the client from v1 failed.' }
Wait-StudySsh -Address $ClientHost
Install-StudyPublicKey -Address $ClientHost
$clientRemote = "$VmUser@$ClientHost"
$negativeCheck = @(& ssh -o BatchMode=yes -o IdentitiesOnly=yes -i $keyPath $clientRemote 'test ! -e /etc/wireguard && ! command -v wg >/dev/null && ! ip link show wg0 >/dev/null 2>&1')
if ($LASTEXITCODE -ne 0) { throw 'WireGuard is present in the proposed v2 baseline; no snapshot was taken.' }
Write-Host 'The client has SSH access and no WireGuard package command, configuration directory, or wg0 link.'
Write-Host 'Requesting a normal client shutdown before the new baseline snapshot.'
& $vbox controlvm $ClientVmName acpipowerbutton
if ($LASTEXITCODE -ne 0) { throw 'Normal client shutdown request failed.' }
$poweredOff = $false
for ($attempt = 0; $attempt -lt 60; $attempt++) {
    if ((Get-StudyVmState -Name $ClientVmName) -eq 'poweroff') { $poweredOff = $true; break }
    Start-Sleep -Seconds 2
}
if (-not $poweredOff) { throw 'Client did not power off normally within two minutes; no new baseline snapshot was taken.' }
Start-Sleep -Seconds 10
$priorPreference = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $snapshotOutput = & $vbox snapshot $ClientVmName take $BaselineV2 2>&1
    $snapshotExit = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $priorPreference
}
$snapshotLog = Join-Path $projectRoot 'results\lifecycle-rehearsal\ssh-baseline-v2-snapshot.txt'
$snapshotOutput | Set-Content -LiteralPath $snapshotLog -Encoding UTF8
if ($snapshotExit -ne 0) { throw "New baseline snapshot failed; inspect $snapshotLog without restoring another snapshot." }
$snapshotText = $snapshotOutput -join ' '
if ($snapshotText -notmatch 'Snapshot taken[.] UUID: ([0-9a-fA-F-]{36})') {
    throw "Snapshot command succeeded, but its UUID was not parsed; inspect $snapshotLog."
}
$newSnapshotUuid = $Matches[1]
$record = [ordered]@{
    created_utc = (Get-Date).ToUniversalTime().ToString('o')
    public_key_fingerprint = [string]$fingerprint
    private_key_location = $keyPath
    note = 'The private key remains in the Windows user profile and is not copied into this project.'
    parent_baseline_name = $BaselineV1
    parent_baseline_uuid = '188b79d2-3e7b-47c5-a382-2af1aa72e41f'
    new_baseline_name = $BaselineV2
    new_baseline_uuid = $newSnapshotUuid
    client_wireguard_absent = $true
    client_shut_down_normally = $true
    endpoints = $checks
    snapshot_log = $snapshotLog
}
$record | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $recordPath -Encoding UTF8
Write-Host "SSH baseline record: $recordPath"
Write-Host "New baseline snapshot: $BaselineV2 $newSnapshotUuid"
