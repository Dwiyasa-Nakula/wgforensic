param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('active', 'stopped', 'rebooted')]
    [string]$Stage
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$root = 'C:\ProgramData\OpenVpnForensicsPilot-01'
$baseline = Get-Content -LiteralPath (Join-Path $root 'baseline.json') -Raw | ConvertFrom-Json
$output = Join-Path $root "$Stage-live"
if (Test-Path -LiteralPath $output) { throw "Evidence stage already exists: $output" }
New-Item -Path $output -ItemType Directory | Out-Null
$started = [DateTime]::UtcNow

function Save-Json([string]$Name, $Value) {
    ConvertTo-Json -InputObject $Value -Depth 6 | Set-Content -LiteralPath (Join-Path $output $Name) -Encoding UTF8
}

$services = @(Get-CimInstance Win32_Service | Where-Object {
    $_.Name -match 'openvpn|ovpn' -or $_.DisplayName -match 'openvpn'
} | Select-Object Name,DisplayName,State,StartMode,StartName,ProcessId,PathName)
$processes = @(Get-CimInstance Win32_Process | Where-Object {
    $_.Name -match 'openvpn|ovpn'
} | Select-Object Name,ProcessId,ParentProcessId,ExecutablePath)
$addresses = @(Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceAlias,InterfaceIndex,IPAddress,PrefixLength,AddressState)
Save-Json 'services.json' $services
Save-Json 'processes.json' $processes
Save-Json 'interfaces.json' $addresses
Save-Json 'adapters.json' @(Get-NetAdapter -IncludeHidden | Select-Object Name,InterfaceDescription,InterfaceIndex,Status,DriverVersion)
Save-Json 'routes.json' @(Get-NetRoute -AddressFamily IPv4 | Select-Object InterfaceAlias,InterfaceIndex,DestinationPrefix,NextHop,RouteMetric)
Save-Json 'dns.json' @(Get-DnsClientServerAddress -AddressFamily IPv4 | Select-Object InterfaceAlias,InterfaceIndex,ServerAddresses)
Save-Json 'udp-endpoints.json' @(Get-NetUDPEndpoint | Where-Object OwningProcess -In $processes.ProcessId |
    Select-Object LocalAddress,LocalPort,OwningProcess)

$baselineTime = [DateTimeOffset]::Parse($baseline.measured_utc).LocalDateTime
foreach ($source in @(
    @{ Log = 'System'; Provider = 'Service Control Manager'; File = 'system-service-events.json' }
    @{ Log = 'Application'; Provider = 'OVPNConnectorService'; File = 'connector-events.json' }
)) {
    $provider = Get-WinEvent -ListProvider $source.Provider -ErrorAction SilentlyContinue
    $events = @()
    if ($provider) {
        $found = @(Get-WinEvent -FilterHashtable @{ LogName = $source.Log; ProviderName = $source.Provider; StartTime = $baselineTime } -ErrorAction SilentlyContinue)
        $events = @(foreach ($event in $found) {
            if ($source.Log -eq 'Application' -or $event.Message -match 'OpenVPN|ovpnconnector') {
                [ordered]@{
                    utc = $event.TimeCreated.ToUniversalTime().ToString('o')
                    id = $event.Id
                    record_id = $event.RecordId
                    provider = $event.ProviderName
                    message = $event.Message
                }
            }
        })
    }
    Save-Json $source.File ([ordered]@{ provider_registered = [bool]$provider; events = $events })
}

$log = Join-Path $root 'ovpnconnector.log'
$logPresent = Test-Path -LiteralPath $log -PathType Leaf
if ($logPresent) { [IO.File]::Copy($log, (Join-Path $output 'ovpnconnector.log'), $false) }
$profile = Join-Path $root 'windows-openvpn-pilot-01.ovpn'
$processSvc = $services | Where-Object Name -eq 'OVPNConnectorService'
$tunnelAddress = @($addresses | Where-Object IPAddress -like '10.240.0.*' | Select-Object -ExpandProperty IPAddress)
Save-Json 'state.json' ([ordered]@{
    stage = $Stage
    boot_utc = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
    service_status = $processSvc.State
    service_start_mode = $processSvc.StartMode
    tunnel_addresses = $tunnelAddress
    native_log_path = $log
    native_log_present = $logPresent
    native_profile_path = $profile
    native_profile_sha256 = (Get-FileHash -LiteralPath $profile -Algorithm SHA256).Hash.ToLowerInvariant()
})

$files = @(Get-ChildItem -LiteralPath $output -File | Sort-Object Name | ForEach-Object {
    [ordered]@{
        name = $_.Name
        bytes = $_.Length
        sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    }
})
Save-Json 'manifest.json' ([ordered]@{
    stage = $Stage
    host = $env:COMPUTERNAME
    start_utc = $started.ToString('o')
    end_utc = [DateTime]::UtcNow.ToString('o')
    memory = 'not_requested_in_this_collector'
    files = $files
})
Get-Content -LiteralPath (Join-Path $output 'state.json') -Raw
