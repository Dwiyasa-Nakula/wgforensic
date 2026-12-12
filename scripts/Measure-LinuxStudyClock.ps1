param(
    [string]$VmHost = '192.168.56.10',
    [string]$VmUser = 'ubuntu',
    [ValidateRange(1,20)][int]$Samples = 5,
    [string]$OutputPath
)

$ErrorActionPreference = 'Stop'
if ($VmHost -notmatch '^[A-Za-z0-9.-]+$' -or $VmUser -notmatch '^[A-Za-z0-9_-]+$') {
    throw 'VmHost or VmUser contains unexpected characters.'
}
$projectRoot = Split-Path -Parent $PSScriptRoot
if (-not $OutputPath) {
    $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
    $OutputPath = Join-Path $projectRoot "results\lifecycle-rehearsal\clock-$stamp.json"
}
if (Test-Path -LiteralPath $OutputPath) { throw "Output already exists: $OutputPath" }
$parent = Split-Path -Parent $OutputPath
if (-not (Test-Path -LiteralPath $parent)) {
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
}
$remote = "$VmUser@$VmHost"
$hostClock = (& w32tm /query /status 2>&1 | Out-String).Trim()
$hostClockExit = $LASTEXITCODE
$guestClock = (& ssh -o ConnectTimeout=10 $remote 'timedatectl status' 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0) { throw "Could not read guest clock status: $guestClock" }
$measurements = @()
for ($i = 1; $i -le $Samples; $i++) {
    $before = [DateTimeOffset]::UtcNow
    $guestText = (& ssh -o ConnectTimeout=10 $remote 'date -u +%s%3N' 2>&1 | Out-String).Trim()
    $after = [DateTimeOffset]::UtcNow
    if ($LASTEXITCODE -ne 0 -or $guestText -notmatch '^\d{13}$') {
        throw "Clock sample $i failed: $guestText"
    }
    $midpoint = $before.AddTicks([long](($after - $before).Ticks / 2))
    $guestTime = [DateTimeOffset]::FromUnixTimeMilliseconds([long]$guestText)
    $rtt = ($after - $before).TotalMilliseconds
    $measurements += [pscustomobject]@{
        sample = $i
        host_before_utc = $before.ToString('o')
        guest_utc = $guestTime.ToString('o')
        host_after_utc = $after.ToString('o')
        guest_minus_host_ms = [math]::Round(($guestTime - $midpoint).TotalMilliseconds, 3)
        round_trip_ms = [math]::Round($rtt, 3)
        half_round_trip_bound_ms = [math]::Round($rtt / 2, 3)
    }
}
$best = $measurements | Sort-Object round_trip_ms | Select-Object -First 1
$record = [pscustomobject]@{
    method = 'SSH bracketed host/guest UTC sampling'
    remote = $remote
    host_w32tm_exit_code = $hostClockExit
    host_w32tm_status = $hostClock
    guest_timedatectl_status = $guestClock
    samples = $measurements
    shortest_round_trip_sample = $best.sample
    interpretation = 'The half-round-trip bound assumes the guest timestamp occurred between the two host timestamps; add millisecond rounding and clock-read error. Authentication prompts inflate this bound.'
}
$record | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Clock record: $OutputPath"
Write-Host ("Best sample {0}: guest-host {1} ms; round trip {2} ms; half-round-trip bound {3} ms" -f $best.sample, $best.guest_minus_host_ms, $best.round_trip_ms, $best.half_round_trip_bound_ms)
if ($best.round_trip_ms -gt 1000) {
    Write-Warning 'SSH authentication or network delay made the clock bound wider than 500 ms. Use SSH keys or a wider timeline tolerance.'
}
