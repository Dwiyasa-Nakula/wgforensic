param(
    [Parameter(Mandatory = $true)]
    [string]$OutputDirectory,
    [ValidateScript({
        if ($_ -in @('10.239.0.2', '10.240.0.1')) { return $true }
        $ip = $null
        if ($_ -notmatch '^(\d{1,3}\.){3}\d{1,3}$' -or
            -not [Net.IPAddress]::TryParse($_, [ref]$ip) -or $ip.ToString() -ne $_) { return $false }
        $bytes = $ip.GetAddressBytes()
        return $bytes[0] -eq 100 -and ($bytes[1] -band 192) -eq 64
    })]
    [string]$Peer = '10.239.0.2'
)

$ErrorActionPreference = 'Stop'
$url = "http://${peer}:18080/workload.bin"
$started = [DateTime]::UtcNow.ToString('o')
if (Test-Path -LiteralPath $OutputDirectory) { throw 'Workload output already exists.' }
$out = (New-Item -ItemType Directory -Path $OutputDirectory).FullName
$payload = Join-Path $out 'workload.bin'

& curl.exe --noproxy '*' --fail --show-error --silent --connect-timeout 5 --max-time 20 --output $payload $url
if ($LASTEXITCODE -ne 0) { throw "HTTP workload failed with curl exit $LASTEXITCODE." }
$httpBytes = (Get-Item -LiteralPath $payload).Length
if ($httpBytes -ne 1024) { throw "Unexpected HTTP payload length: $httpBytes." }

# Send a single DNS A/IN query for pilot.test to the lab server's custom port.
$id = Get-Random -Minimum 0 -Maximum 65536
[byte[]]$query = @(
    ($id -shr 8), ($id -band 255), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
    5, 112, 105, 108, 111, 116, 4, 116, 101, 115, 116, 0, 0, 1, 0, 1
)
$dns = [Net.Sockets.UdpClient]::new()
try {
    $dns.Client.ReceiveTimeout = 3000
    $dns.Connect($peer, 15353)
    [void]$dns.Send($query, $query.Length)
    $sender = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
    $answer = $dns.Receive([ref]$sender)
} finally {
    $dns.Dispose()
}

# The study peer returns the question and one compressed A record with four address bytes.
if ($answer.Length -ne ($query.Length + 16) -or
    $answer[0] -ne $query[0] -or $answer[1] -ne $query[1] -or
    ($answer[2] -band 128) -eq 0 -or ($answer[3] -band 15) -ne 0 -or
    $answer[6] -ne 0 -or $answer[7] -ne 1) {
    throw 'Unexpected DNS response header from the lab peer.'
}
$offset = $query.Length
if (($answer[$offset..($offset + 11)] -join ',') -ne '192,12,0,1,0,1,0,0,0,60,0,4') {
    throw 'Unexpected DNS A record from the lab peer.'
}
$address = $answer[($offset + 12)..($offset + 15)] -join '.'
if ($address -ne $peer) { throw "Unexpected DNS answer: $address." }

[ordered]@{
    started_utc = $started
    ended_utc = [DateTime]::UtcNow.ToString('o')
    http_url = $url
    http_response_bytes = $httpBytes
    http_payload_sha256 = (Get-FileHash -LiteralPath $payload -Algorithm SHA256).Hash.ToLowerInvariant()
    dns_query = 'pilot.test'
    dns_server_port = 15353
    dns_answer = $address
} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $out 'client-workload.json') -Encoding UTF8
