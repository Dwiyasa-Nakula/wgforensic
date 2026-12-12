param(
    [string]$OutputDirectory = (Join-Path (Split-Path $PSScriptRoot -Parent) ('vm-data\windows-live-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))),
    [switch]$CaptureMemory,
    [string]$WinPmemPath
)

$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $OutputDirectory) { throw "Output already exists: $OutputDirectory" }
if ($CaptureMemory) {
    if (-not $WinPmemPath -or -not (Test-Path -LiteralPath $WinPmemPath -PathType Leaf)) {
        throw 'CaptureMemory requires -WinPmemPath pointing to a locally verified WinPmem mini executable.'
    }
    $principal = [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run PowerShell as Administrator for physical memory capture.'
    }
    $ramBytes = [long](Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory
    $captureDrive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot([IO.Path]::GetFullPath($OutputDirectory)))
    if ($captureDrive.AvailableFreeSpace -lt ($ramBytes + 2GB)) {
        throw 'Insufficient free space for RAM capture plus 2 GiB margin; choose another output volume.'
    }
}
$out = [IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Path $out | Out-Null
$warnings = [Collections.Generic.List[string]]::new()
$started = (Get-Date).ToUniversalTime().ToString('o')
$wireguardExe = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'

try {
    Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,OSArchitecture,LastBootUpTime |
        ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $out 'os.json') -Encoding utf8
} catch { $warnings.Add("OS inventory: $($_.Exception.Message)") }
try {
    Get-CimInstance Win32_Service | Where-Object { $_.Name -match 'WireGuard' -or $_.PathName -match 'WireGuard' } |
        Select-Object Name,DisplayName,State,StartMode,PathName,ProcessId |
        ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $out 'services.json') -Encoding utf8
} catch { $warnings.Add("Service inventory: $($_.Exception.Message)") }
try {
    Get-NetIPAddress | Select-Object InterfaceAlias,InterfaceIndex,AddressFamily,IPAddress,PrefixLength,Type,AddressState |
        ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $out 'interface-addresses.json') -Encoding utf8
    Get-NetRoute | Select-Object InterfaceAlias,InterfaceIndex,AddressFamily,DestinationPrefix,NextHop,RouteMetric |
        ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $out 'routes.json') -Encoding utf8
} catch { $warnings.Add("Network inventory: $($_.Exception.Message)") }

if (Test-Path -LiteralPath $wireguardExe -PathType Leaf) {
    try {
        & $wireguardExe /dumplog | Out-File -LiteralPath (Join-Path $out 'diagnostic-log.txt') -Encoding utf8
        if ($LASTEXITCODE -ne 0) { $warnings.Add("wireguard /dumplog exited $LASTEXITCODE") }
    } catch { $warnings.Add("Diagnostic log: $($_.Exception.Message)") }
} else { $warnings.Add('WireGuard for Windows executable not found in Program Files.') }

$configRoot = Join-Path $env:ProgramFiles 'WireGuard\Data\Configurations'
if (Test-Path -LiteralPath $configRoot) {
    $configOut = Join-Path $out 'configurations'
    New-Item -ItemType Directory -Path $configOut | Out-Null
    try {
        foreach ($file in Get-ChildItem -LiteralPath $configRoot -File -ErrorAction Stop) {
            if ($file.Name -notlike '*.conf.dpapi') { continue }
            try { Copy-Item -LiteralPath $file.FullName -Destination (Join-Path $configOut $file.Name) -ErrorAction Stop }
            catch { $warnings.Add("Could not copy encrypted configuration $($file.Name): $($_.Exception.Message)") }
        }
    } catch { $warnings.Add("Could not list encrypted configurations: $($_.Exception.Message)") }
} else { $warnings.Add('WireGuard configuration directory not found or inaccessible.') }

$eventOut = Join-Path $out 'eventlogs'
New-Item -ItemType Directory -Path $eventOut | Out-Null
foreach ($channel in @('System', 'Application')) {
    $destination = Join-Path $eventOut ($channel + '.evtx')
    & wevtutil.exe epl $channel $destination
    if ($LASTEXITCODE -ne 0) { $warnings.Add("Could not export $channel event log (exit $LASTEXITCODE)") }
}

$memoryStatus = 'not_requested'
$memoryToolSha256 = $null
if ($CaptureMemory) {
    $memoryToolSha256 = (Get-FileHash -LiteralPath $WinPmemPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $memoryPath = Join-Path $out 'physical-memory.raw'
    $memoryStatus = 'failed'
    try {
        & $WinPmemPath $memoryPath
        if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $memoryPath) -and
            (Get-Item -LiteralPath $memoryPath).Length -gt 0) { $memoryStatus = 'complete' }
        else { $warnings.Add("WinPmem failed with exit code $LASTEXITCODE") }
    } catch { $warnings.Add("WinPmem: $($_.Exception.Message)") }
}

$files = @(Get-ChildItem -LiteralPath $out -Recurse -File | ForEach-Object {
    [pscustomobject]@{
        path = $_.FullName.Substring($out.Length + 1)
        size = $_.Length
        sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    }
})
[pscustomobject]@{
    acquisition_type = 'windows_live'
    started_utc = $started
    completed_utc = (Get-Date).ToUniversalTime().ToString('o')
    memory_status = $memoryStatus
    memory_tool_path = $(if ($CaptureMemory) { [IO.Path]::GetFullPath($WinPmemPath) } else { $null })
    memory_tool_sha256 = $memoryToolSha256
    files = $files
    warnings = @($warnings)
    note = 'Live commands and physical RAM acquisition alter target state. RAM and logs may contain secrets. DPAPI configurations remain encrypted.'
} | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $out 'manifest.json') -Encoding utf8
Write-Host "Windows evidence: $out (memory: $memoryStatus)"
if ($memoryStatus -eq 'failed') { throw 'Memory acquisition failed; inspect manifest and preserve partial output.' }
