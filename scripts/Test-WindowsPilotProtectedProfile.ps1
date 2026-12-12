param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9+/]{43}=$')]
    [string]$ExpectedPublicKey
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($env:COMPUTERNAME -ne 'Win11-VM') { throw 'Run only on the Windows lab guest.' }
$wireguard = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
$wg = Join-Path $env:ProgramFiles 'WireGuard\wg.exe'
$name = 'wg-winpilot-dpapi-01'
$serviceName = 'WireGuardTunnel$' + $name
$original = 'WireGuardTunnel$wg-winpilot-01'
$profile = Join-Path $env:ProgramFiles "WireGuard\Data\Configurations\$name.conf.dpapi"
$output = Join-Path $env:ProgramData 'WG-Forensics-Pilot-01\dpapi-import-01\protected-profile-validation.json'
if ((Test-Path -LiteralPath $output) -or (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) {
    throw 'Expected a fresh validation checkpoint.'
}

$started = [DateTime]::UtcNow.ToString('o')
$restoreOriginal = (Get-Service -Name $original).Status -eq 'Running'
try {
    if ($restoreOriginal) { Stop-Service -Name $original }
    $installer = Start-Process $wireguard -ArgumentList @('/installtunnelservice', ('"{0}"' -f $profile)) -PassThru -WindowStyle Hidden
    if (-not $installer.WaitForExit(20000) -or $installer.ExitCode -ne 0) {
        throw 'Could not install the protected tunnel service.'
    }
    (Get-Service -Name $serviceName).WaitForStatus('Running', [TimeSpan]::FromSeconds(20))
    $public = (& $wg show $name public-key) -join ''
    if ($LASTEXITCODE -ne 0 -or $public -cne $ExpectedPublicKey) { throw 'Unexpected protected profile public identity.' }
    $ping = @(& ping.exe -n 2 -w 1300 10.239.0.2)
    $replies = @($ping | Where-Object { $_ -match '^Reply from 10\.239\.0\.2:' }).Count
    if ($LASTEXITCODE -ne 0 -or $replies -lt 1) { throw 'The protected profile did not carry the test ping.' }
    $handshakes = (& $wg show $name latest-handshakes) -join ''
    if ($LASTEXITCODE -ne 0 -or $handshakes -notmatch '\s[1-9]\d*$') { throw 'The protected profile did not record a handshake.' }
    $record = [ordered]@{
        started_utc = $started
        validation_utc = [DateTime]::UtcNow.ToString('o')
        protected_profile = $profile
        app_load_method = 'WireGuard /installtunnelservice from native .conf.dpapi'
        public_identity_matches_input = $true
        lab_echo_replies = $replies
        nonzero_handshake = $true
    }
} finally {
    if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
        Stop-Service -Name $serviceName -ErrorAction SilentlyContinue
        $remove = Start-Process $wireguard -ArgumentList @('/uninstalltunnelservice', $name) -PassThru -WindowStyle Hidden
        if (-not $remove.WaitForExit(20000) -or $remove.ExitCode -ne 0) {
            Write-Warning 'Temporary tunnel service cleanup needs follow-up.'
        }
    }
    if ($restoreOriginal) { Start-Service -Name $original }
}
$record.original_service_restored = ((Get-Service -Name $original).Status -eq 'Running')
$record.temporary_service_removed = -not [bool](Get-Service -Name $serviceName -ErrorAction SilentlyContinue)
$record | ConvertTo-Json | Set-Content -LiteralPath $output -Encoding UTF8
$record | ConvertTo-Json -Compress
