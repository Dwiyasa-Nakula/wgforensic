# Close the incomplete S2-01 attempt cleanly, then use a fresh rehearsal ID.
param(
    [string]$PeerManifest = '.\results\lifecycle-rehearsal\peer-prep-20261108-231349.json'
)

$ErrorActionPreference = 'Stop'
$vbox = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
$vmName = 'WGCleanENV'
$projectRoot = Split-Path -Parent $PSScriptRoot
$failedRun = Join-Path $projectRoot 'results\lifecycle-rehearsal\rehearsal-S2-01'
$newRun = Join-Path $projectRoot 'results\lifecycle-rehearsal\rehearsal-S2-02'
if (-not (Test-Path -LiteralPath (Join-Path $failedRun 'capture.json') -PathType Leaf) -or
    -not (Test-Path -LiteralPath (Join-Path $failedRun 'run-notes.md') -PathType Leaf) -or
    (Test-Path -LiteralPath $newRun)) {
    throw 'The expected incomplete S2-01 attempt is absent, or S2-02 already exists.'
}
$capture = Get-Content -LiteralPath (Join-Path $failedRun 'capture.json') -Raw -Encoding UTF8 | ConvertFrom-Json
if ($capture.status -ne 'trace_collected' -or
    (Test-Path -LiteralPath (Join-Path $failedRun 'client-setup.json'))) {
    throw 'S2-01 is not the expected pre-setup clock failure; inspect it before retry.'
}
function Get-ClientState {
    $info = @(& $vbox showvminfo $vmName --machinereadable 2>&1)
    if ($LASTEXITCODE -ne 0) { throw "Cannot inspect $vmName. $info" }
    $line = @($info | Where-Object { $_ -match '^VMState=' } | Select-Object -First 1)
    if ($line.Count -ne 1) { throw 'VBoxManage did not report VMState.' }
    return ($line[0] -replace '^VMState="([^"]+)"$', '$1')
}
$state = Get-ClientState
if ($state -eq 'running') {
    Write-Host 'Requesting normal ACPI shutdown of the incomplete S2-01 client boot.'
    & $vbox controlvm $vmName acpipowerbutton
    if ($LASTEXITCODE -ne 0) { throw 'ACPI shutdown request failed; leave the VM state intact.' }
    $poweredOff = $false
    for ($attempt = 0; $attempt -lt 60; $attempt++) {
        if ((Get-ClientState) -eq 'poweroff') { $poweredOff = $true; break }
        Start-Sleep -Seconds 2
    }
    if (-not $poweredOff) { throw 'Client did not power off normally within two minutes.' }
} elseif ($state -ne 'poweroff') {
    throw "Client VM state is $state; do not restore the baseline."
}
Start-Sleep -Seconds 10
Add-Content -LiteralPath (Join-Path $failedRun 'run-notes.md') -Encoding UTF8 -Value @(
    ""
    "- Normal client shutdown confirmed UTC: $((Get-Date).ToUniversalTime().ToString('o'))"
    "- S2-01 retained as incomplete. The retry uses rehearsal-S2-02."
)
Write-Host 'Client powered off; preserving incomplete S2-01 and starting rehearsal-S2-02.'
& (Join-Path $PSScriptRoot 'Invoke-LinuxS2Rehearsal.ps1') -PeerManifest $PeerManifest -RunId 'rehearsal-S2-02'
