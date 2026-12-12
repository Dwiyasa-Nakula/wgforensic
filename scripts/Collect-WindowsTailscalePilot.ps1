param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('installed', 'active', 'stopped', 'rebooted')]
    [string]$Stage,
    [string]$PeerIPv4
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$root = 'C:\ProgramData\TailscaleForensicsPilot-01'
$native = 'C:\ProgramData\Tailscale'
$exe = 'C:\Program Files\Tailscale\tailscale.exe'
$out = Join-Path $root "$Stage-live"
$baseline = Get-Content -LiteralPath (Join-Path $root 'baseline.json') -Raw | ConvertFrom-Json
if (Test-Path -LiteralPath $out) { throw "Evidence stage already exists: $out" }
New-Item -Path $out -ItemType Directory | Out-Null
$start = [DateTime]::UtcNow

function Save-Json([string]$Name, $Value) {
    ConvertTo-Json -InputObject $Value -Depth 7 | Set-Content -LiteralPath (Join-Path $out $Name) -Encoding UTF8
}

$service = Get-CimInstance Win32_Service -Filter "Name='Tailscale'"
Save-Json 'service.json' ($service | Select-Object Name, State, StartMode, StartName, ProcessId, PathName)
$adapter = @(Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -match 'Tailscale' -or $_.InterfaceDescription -match 'Tailscale' } |
    Select-Object Name, InterfaceDescription, InterfaceIndex, Status, DriverVersion)
$ifIndexes = @($adapter | Select-Object -ExpandProperty InterfaceIndex)
Save-Json 'network.json' ([ordered]@{
    adapters = $adapter
    addresses = @(Get-NetIPAddress | Where-Object InterfaceIndex -In $ifIndexes | Select-Object InterfaceIndex, IPAddress, PrefixLength, AddressState)
    routes = @(Get-NetRoute | Where-Object InterfaceIndex -In $ifIndexes | Select-Object InterfaceIndex, DestinationPrefix, NextHop, RouteMetric)
    dns = @(Get-DnsClientServerAddress | Where-Object InterfaceIndex -In $ifIndexes | Select-Object InterfaceIndex, AddressFamily, ServerAddresses)
    udp_endpoints = @(Get-NetUDPEndpoint | Where-Object OwningProcess -eq $service.ProcessId | Select-Object LocalAddress, LocalPort)
})

$status = $null
if ($service.State -eq 'Running') {
    $status = (& $exe status --json | Out-String) | ConvertFrom-Json
}
$peer = @($status.Peer.PSObject.Properties | ForEach-Object Value | Where-Object {
    if ($PeerIPv4) { $PeerIPv4 -in $_.TailscaleIPs } else { $_.HostName -eq 'u24-tailscale-lab' }
} |
    Select-Object HostName, TailscaleIPs, Online, Active, CurAddr, Relay, PeerRelay, LastHandshake, RxBytes, TxBytes)
Save-Json 'status.json' ([ordered]@{
    stage = $Stage
    boot_utc = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
    backend_state = $status.BackendState
    service_state = $service.State
    version = $status.Version
    self = $status.Self | Select-Object HostName, TailscaleIPs, Online, InNetworkMap
    lab_peer = $peer
})

$locations = @($native, (Join-Path $native 'Logs'), (Join-Path $env:LOCALAPPDATA 'Tailscale'))
$nativeRows = @(foreach ($location in $locations) {
    if (-not (Test-Path -LiteralPath $location -PathType Container)) {
        [ordered]@{ path = $location; status = 'directory_unavailable' }
        continue
    }
    foreach ($file in Get-ChildItem -LiteralPath $location -File -Force) {
        $row = [ordered]@{ path = $file.FullName; bytes = $file.Length; last_write_utc = $file.LastWriteTimeUtc.ToString('o') }
        try {
            $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            $after = Get-Item -LiteralPath $file.FullName -Force
            if ($file.Length -eq $after.Length -and $file.LastWriteTimeUtc -eq $after.LastWriteTimeUtc) {
                $row.sha256 = $hash
                $row.status = 'stable_size_and_mtime_during_read'
            } else { $row.status = 'changed_during_read' }
        } catch { $row.status = 'hash_unavailable' }
        $row
    }
})
Save-Json 'native-files.json' $nativeRows
$statePath = Join-Path $native 'server-state.conf'
$meta = [ordered]@{ path = $statePath; parsed_json_container = $false }
if (Test-Path -LiteralPath $statePath -PathType Leaf) {
    try {
        $parsed = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
        $names = @($parsed.PSObject.Properties | ForEach-Object { $_.Name })
        $meta.parsed_json_container = $true
        $meta.top_level_properties = $names.Count
        $meta.known_state_fields_present = @('_machinekey', '_profiles', '_current-profile', '_legacy-prefs' | Where-Object { $_ -in $names })
    } catch { $meta.read_or_parse_failed = $true }
}
$policy = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Tailscale' -Name EncryptState -ErrorAction SilentlyContinue
$meta.encrypt_state_policy = $policy.EncryptState
Save-Json 'state-file-metadata.json' $meta

$since = [DateTimeOffset]::Parse($baseline.utc).LocalDateTime
$events = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; StartTime = $since } -ErrorAction SilentlyContinue |
    Where-Object Message -Match 'Tailscale' | ForEach-Object {
        [ordered]@{ utc = $_.TimeCreated.ToUniversalTime().ToString('o'); id = $_.Id; record_id = $_.RecordId; message = $_.Message }
    })
Save-Json 'system-service-events.json' $events
$files = @(Get-ChildItem -LiteralPath $out -File | Sort-Object Name | ForEach-Object {
    [ordered]@{ name = $_.Name; bytes = $_.Length; sha256 = (Get-FileHash -LiteralPath $_.FullName).Hash.ToLowerInvariant() }
})
Save-Json 'manifest.json' ([ordered]@{
    stage = $Stage
    host = $env:COMPUTERNAME
    start_utc = $start.ToString('o')
    end_utc = [DateTime]::UtcNow.ToString('o')
    files = $files
})
Get-Content -LiteralPath (Join-Path $out 'status.json') -Raw
