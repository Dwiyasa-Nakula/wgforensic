param(
    [Parameter(Mandatory)][string]$PeerHost,
    [string]$PeerUser = 'ubuntu',
    [string]$RunId = (Get-Date -Format 'yyyyMMdd-HHmmss')
)

$ErrorActionPreference = 'Stop'
if ($PeerHost -notmatch '^[A-Za-z0-9.-]+$' -or
    $PeerUser -notmatch '^[A-Za-z0-9_-]+$' -or
    $RunId -notmatch '^[A-Za-z0-9_-]+$') {
    throw 'Invalid host, user, or run ID.'
}
$projectRoot = Split-Path -Parent $PSScriptRoot
$remote = "$PeerUser@$PeerHost"
$remoteScript = "/tmp/wg-peer-setup-$RunId.sh"
$remoteOutput = "/tmp/wg-peer-prep-$RunId.json"
$localParent = Join-Path $projectRoot 'results\lifecycle-rehearsal'
$localOutput = Join-Path $localParent "peer-prep-$RunId.json"
if (Test-Path -LiteralPath $localOutput) { throw "Output already exists: $localOutput" }
New-Item -ItemType Directory -Path $localParent -Force | Out-Null
& scp (Join-Path $PSScriptRoot 'Prepare-LinuxStudyPeer.sh') "${remote}:$remoteScript"
if ($LASTEXITCODE -ne 0) { throw 'Could not copy peer setup script.' }
& ssh -tt $remote "sudo bash $remoteScript $remoteOutput"
if ($LASTEXITCODE -ne 0) { throw 'Peer setup failed; inspect console output.' }
& scp -p "${remote}:$remoteOutput" $localOutput
if ($LASTEXITCODE -ne 0) { throw 'Could not copy the public peer manifest.' }
$record = Get-Content -LiteralPath $localOutput -Raw -Encoding UTF8 | ConvertFrom-Json
if ($record.hostonly_ip -ne '192.168.56.20/24' -or
    $record.peer_public_key -notmatch '^[A-Za-z0-9+/]{43}=$' -or
    $record.role -ne 'wireguard_peer') {
    throw "Peer manifest has unexpected fields: $localOutput"
}
Write-Host "Peer preparation record: $localOutput"
Write-Host "Peer host-only address: $($record.hostonly_ip)"
Write-Host "Peer public-key SHA-256: $($record.peer_public_key_sha256)"
