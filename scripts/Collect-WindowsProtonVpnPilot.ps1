param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('baseline', 'ready', 'active', 'disconnected', 'rebooted')]
    [string]$Stage,
    [string]$OutputRoot = 'C:\ProgramData\ProtonVpnForensicsPilot-01'
)

$ErrorActionPreference = 'Stop'
$start = [DateTime]::UtcNow
$out = Join-Path $OutputRoot "$Stage-live"
if (Test-Path -LiteralPath $out) { throw "Evidence stage already exists: $out" }
New-Item -Path $out -ItemType Directory | Out-Null

function Save-Json([string]$Name, $Value) {
    ConvertTo-Json -InputObject $Value -Depth 7 |
        Set-Content -LiteralPath (Join-Path $out $Name) -Encoding UTF8
}

$os = Get-CimInstance Win32_OperatingSystem
$services = @(Get-CimInstance Win32_Service | Where-Object {
    "$($_.Name) $($_.DisplayName)" -match 'Proton.?VPN'
} | Select-Object Name, DisplayName, State, StartMode, StartName, ProcessId, PathName)
$processes = @(Get-Process | Where-Object ProcessName -match '^Proton.?VPN' |
    Select-Object ProcessName, Id, Path, ProductVersion)
Save-Json 'system.json' ([ordered]@{
    os = $os | Select-Object Caption, Version, BuildNumber, OSArchitecture
    boot_utc = $os.LastBootUpTime.ToUniversalTime().ToString('o')
    services = $services
    processes = $processes
    installed_packages = @(Get-ItemProperty -Path @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    ) -ErrorAction SilentlyContinue | Where-Object DisplayName -match '^Proton\s*VPN' |
        Select-Object DisplayName, DisplayVersion, Publisher, InstallLocation)
})

$processIds = @((@($services.ProcessId) + @($processes.Id)) |
    Where-Object { $_ -gt 0 } | Sort-Object -Unique)
Save-Json 'network.json' ([ordered]@{
    adapters = @(Get-NetAdapter -IncludeHidden |
        Select-Object Name, InterfaceDescription, InterfaceIndex, Status, DriverVersion)
    addresses = @(Get-NetIPAddress |
        Select-Object InterfaceIndex, IPAddress, AddressFamily, PrefixLength, AddressState)
    routes = @(Get-NetRoute |
        Select-Object InterfaceIndex, DestinationPrefix, NextHop, RouteMetric, Protocol)
    dns = @(Get-DnsClientServerAddress | Select-Object InterfaceIndex, AddressFamily, ServerAddresses)
    udp_endpoints = @(Get-NetUDPEndpoint | Where-Object OwningProcess -In $processIds |
        Select-Object OwningProcess, LocalAddress, LocalPort)
    tcp_connections = @(Get-NetTCPConnection | Where-Object OwningProcess -In $processIds |
        Select-Object OwningProcess, LocalAddress, LocalPort, RemoteAddress, RemotePort, State)
})

$installRoot = Join-Path $env:ProgramFiles 'Proton\VPN'
$versionDirs = @(Get-ChildItem -LiteralPath $installRoot -Directory -ErrorAction SilentlyContinue |
    Where-Object Name -match '^v\d' | Select-Object -ExpandProperty FullName)
$userRoot = Join-Path $env:LOCALAPPDATA 'Proton\Proton VPN'
$files = @(
    Join-Path $installRoot 'Install.log.txt'
    Join-Path $userRoot 'Logs\client-logs.txt'
    foreach ($dir in $versionDirs) {
        Join-Path $dir 'ProtonVPN.Client.exe'
        Join-Path $dir 'ProtonVPNService.exe'
        Join-Path $dir 'ServiceData\Logs\service-logs.txt'
        Join-Path $dir 'ServiceData\ServiceSettings.json'
        Join-Path $dir 'ServiceData\WireGuardServerRoutes.json'
    }
)
$native = @(foreach ($path in $files) {
    $row = [ordered]@{ path = $path }
    try {
        $file = Get-Item -LiteralPath $path -ErrorAction Stop
        $row.bytes = $file.Length
        $row.last_write_utc = $file.LastWriteTimeUtc.ToString('o')
        $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        $after = Get-Item -LiteralPath $path -ErrorAction Stop
        if ($file.Length -eq $after.Length -and $file.LastWriteTimeUtc -eq $after.LastWriteTimeUtc) {
            $row.sha256 = $hash
            $row.status = 'stable_size_and_mtime_during_read'
        } else {
            $row.status = 'changed_during_read'
        }
    } catch {
        $row.status = if ($_.CategoryInfo.Category -eq 'ObjectNotFound') { 'not_found' } else { 'unavailable' }
    }
    $row
})
Save-Json 'native-files.json' $native

$manifestFiles = @(Get-ChildItem -LiteralPath $out -File | Sort-Object Name | ForEach-Object {
    [ordered]@{ name = $_.Name; bytes = $_.Length; sha256 = (Get-FileHash -LiteralPath $_.FullName).Hash.ToLowerInvariant() }
})
Save-Json 'manifest.json' ([ordered]@{
    stage = $Stage
    host = $env:COMPUTERNAME
    start_utc = $start.ToString('o')
    end_utc = [DateTime]::UtcNow.ToString('o')
    files = $manifestFiles
})
Get-Item -LiteralPath (Join-Path $out 'manifest.json')
