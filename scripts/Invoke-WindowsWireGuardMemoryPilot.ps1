param(
    [Parameter(Mandatory = $true)]
    [string]$SshKey,
    [string]$VBoxManage = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
)

$ErrorActionPreference = 'Stop'
$workspace = Split-Path -Parent $PSScriptRoot
$vmId = 'f406f760-12d0-4d3d-97cd-f11d9d3334d0'
if (-not (Test-Path -LiteralPath $SshKey -PathType Leaf)) { throw 'Lab SSH key is unavailable.' }
try {
    $vmInfo = @(& $VBoxManage showvminfo $vmId --machinereadable 2>$null)
} catch {
    throw 'Run this script from the host Windows account that owns the running Win11-VM.'
}
if ($LASTEXITCODE -ne 0 -or $vmInfo -notcontains 'VMState="running"') {
    throw 'Run this script from the host Windows account that owns the running Win11-VM.'
}
$ramLine = @($vmInfo | Where-Object { $_ -match '^memory=\d+$' })
if ($ramLine.Count -ne 1 -or $ramLine[0] -notmatch '^memory=(\d+)$') { throw 'Guest RAM size is unavailable.' }
$requiredBytes = [long]$Matches[1] * 1MB + 2GB
$drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($workspace))
if ($drive.AvailableFreeSpace -lt $requiredBytes) { throw 'Free space is below guest RAM plus 2 GiB.' }

$sshOptions = @('-4','-n','-T','-i',$SshKey,'-o','IdentitiesOnly=yes','-o','BatchMode=yes',
    '-o','ConnectTimeout=5','-o','ServerAliveInterval=5','-o','ServerAliveCountMax=3')

function Invoke-LabCommand {
    param([int]$Port, [string]$Account, [string]$Command)
    $reply = @(& ssh @sshOptions -p $Port $Account $Command)
    if ($LASTEXITCODE -ne 0) { throw "SSH command failed for $Account on port $Port." }
    return $reply
}

$client = 'vboxuser@localhost'
$peer = 'ubuntu@localhost'
$clientCheck = Invoke-LabCommand 2222 $client 'hostname & ipconfig'
if ($clientCheck -notcontains 'Win11-VM' -or ($clientCheck -join ' ') -notmatch '\b192\.168\.56\.104\b') {
    throw 'The Windows SSH identity or host-only address has changed.'
}
$pilotPath = Join-Path $workspace 'results\windows-wireguard-pilot-01\peer-activation.json'
$identity = Get-Content -LiteralPath $pilotPath -Raw | ConvertFrom-Json
$peerCheck = Invoke-LabCommand 2223 $peer 'hostname; ip -br -4 addr show enp0s8; sudo -n wg show wgwinpilot public-key; sudo -n wg show wgwinpilot peers'
if ($peerCheck -notcontains $identity.hostname -or $peerCheck -cnotcontains $identity.peer_public_key -or
    $peerCheck -cnotcontains $identity.client_public_key -or ($peerCheck -join ' ') -notmatch '\b192\.168\.56\.105/24\b') {
    throw 'The replacement peer identity, tunnel keys, or host-only address has changed.'
}

$id = [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss')
$result = Join-Path $workspace "results\windows-wireguard-memory-$id"
$output = Join-Path $workspace "vm-data\windows-wireguard-memory-$id"
$unit = "wg-winmemory-$id"
$remote = "/home/ubuntu/wg-winpilot-01/$unit"
$captureArgs = "-Z ubuntu -i enp0s8 -U -s 0 -w $remote/outer.pcap udp port 51820 and host 192.168.56.104 and host 192.168.56.105"
New-Item -ItemType Directory -Path $result | Out-Null
$startedUtc = [DateTime]::UtcNow.ToString('o')
$job = $null
$captureStarted = $false
$peerCaptureVerified = $false
try {
    Invoke-LabCommand 2223 $peer "mkdir -m 700 $remote && sudo -n systemd-run --unit=$unit --property=RuntimeMaxSec=240 --property=KillSignal=SIGINT /usr/bin/tcpdump $captureArgs" | Out-Host
    $captureStarted = $true
    Invoke-LabCommand 2223 $peer "for i in 1 2 3 4 5; do if systemctl is-active --quiet $unit && test -s $remote/outer.pcap; then exit 0; fi; sleep 1; done; exit 1" | Out-Null

    $restart = 'Restart-Service -Name ''WireGuardTunnel$wg-winpilot-01'' -ErrorAction Stop'
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($restart))
    Invoke-LabCommand 2222 $client "powershell.exe -NoProfile -EncodedCommand $encoded" | Out-Null
    $ping = Invoke-LabCommand 2222 $client 'ping.exe -n 2 -w 1500 10.239.0.2'
    $ping | Set-Content -LiteralPath (Join-Path $result 'initial-ping.txt') -Encoding UTF8
    if (($ping -join ' ') -notmatch 'Reply from 10\.239\.0\.2:') { throw 'The controlled tunnel ping did not receive a reply.' }

    $job = Start-Job -ArgumentList $SshKey -ScriptBlock {
        param($Key)
        & ssh -4 -n -T -i $Key -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -p 2222 vboxuser@localhost 'ping.exe -n 90 -w 1500 10.239.0.2'
        if ($LASTEXITCODE -ne 0) { throw 'Ongoing tunnel stimulus did not finish.' }
    }
    $ongoingReady = $false
    for ($attempt = 0; $attempt -lt 10; $attempt++) {
        $lines = Receive-Job $job -Keep -ErrorAction SilentlyContinue
        if (($lines -join ' ') -match 'Reply from 10\.239\.0\.2:') { $ongoingReady = $true; break }
        if ($job.State -notin 'NotStarted','Running') { break }
        Start-Sleep -Seconds 1
    }
    if (-not $ongoingReady) { throw 'Ongoing tunnel traffic was not confirmed before memory capture.' }
    Invoke-LabCommand 2223 $peer 'date -u --iso-8601=ns; sudo -n wg show wgwinpilot latest-handshakes; sudo -n wg show wgwinpilot transfer' |
        Set-Content -LiteralPath (Join-Path $result 'peer-before-memory.txt') -Encoding UTF8
    & (Join-Path $PSScriptRoot 'Capture-UbuntuVmCore.ps1') -VmId $vmId -VBoxManage $VBoxManage -OutputDirectory $output -CoreFileName 'windows-vmcore.elf'
    Invoke-LabCommand 2223 $peer 'date -u --iso-8601=ns; sudo -n wg show wgwinpilot latest-handshakes; sudo -n wg show wgwinpilot transfer' |
        Set-Content -LiteralPath (Join-Path $result 'peer-after-memory.txt') -Encoding UTF8
} finally {
    if ($job) {
        if ($job.State -eq 'Running') { Stop-Job $job -ErrorAction SilentlyContinue }
        Receive-Job $job -ErrorAction SilentlyContinue | Set-Content -LiteralPath (Join-Path $result 'ongoing-ping.txt') -Encoding UTF8
        Remove-Job $job -Force -ErrorAction SilentlyContinue
    }
    if ($captureStarted) {
        try {
            $log = Invoke-LabCommand 2223 $peer "sudo -n systemctl stop $unit; sudo -n journalctl -u $unit --no-pager -o short-iso; sha256sum $remote/outer.pcap"
            $log | Set-Content -LiteralPath (Join-Path $result 'peer-capture.txt') -Encoding UTF8
            $copy = Join-Path $result 'outer.pcap'
            & scp -4 -i $SshKey -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=5 -P 2223 "${peer}:$remote/outer.pcap" $copy
            if ($LASTEXITCODE -ne 0 -or (Get-FileHash -LiteralPath $copy).Hash -ine ($log[-1] -split ' ')[0]) {
                throw 'Peer PCAP copy or hash verification failed.'
            }
            $peerCaptureVerified = $true
        } catch {
            Write-Warning "Peer capture retrieval needs follow-up. $($_.Exception.Message)"
        }
    }
}

[ordered]@{
    id = $id
    started_utc = $startedUtc
    completed_utc = [DateTime]::UtcNow.ToString('o')
    memory_manifest = Join-Path $output 'manifest.json'
    peer_capture_verified = $peerCaptureVerified
    stimulus = 'Windows ICMP echo requests to the controlled Ubuntu tunnel peer 10.239.0.2'
    host_only_endpoints = @('192.168.56.104','192.168.56.105')
    baseline_pilot = 'windows-wireguard-pilot-01'
} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $result 'run.json') -Encoding UTF8
Write-Host "Windows memory pilot records saved in $result"
