# Resume the registered formal Linux matrix. Each row restores the v3 baseline.
# Stop at the first failed row; never reuse or silently retry an invalid ID.
param(
    [switch]$DryRun,
    [ValidateRange(1,34)][int]$MaxRuns = 34,
    [string]$PeerManifest = '.\results\lifecycle-rehearsal\peer-prep-20261108-231349.json'
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$registerPath = Join-Path $projectRoot 'results\run-register.csv'
$studyRoot = Join-Path $projectRoot 'results\lifecycle-study'
$preflightScript = Join-Path $PSScriptRoot 'Test-LinuxFormalPreflight.ps1'
$runScript = Join-Path $PSScriptRoot 'Invoke-LinuxFormalRun.ps1'
$expectedScenarios = @('N0','N1','S0','S1','S2','S3','S4a','S4b','S5a','S5b')

function Get-StudyQueue {
    $rows = @(Import-Csv -LiteralPath $registerPath)
    if ($rows.Count -ne 34 -or
        @($rows | Where-Object { $_.run_id -eq 'linux-S2-01' -and $_.status -eq 'invalid' }).Count -ne 1 -or
        @($rows | Where-Object { $_.run_id -eq 'linux-S2-02' -and $_.status -eq 'invalid' }).Count -ne 1 -or
        @($rows | Where-Object { $_.run_id -eq 'linux-S0-02' -and $_.status -eq 'invalid' }).Count -ne 1 -or
        @($rows | Where-Object { $_.run_id -eq 'linux-S4b-01' -and $_.status -eq 'invalid' }).Count -ne 1) {
        throw 'The register must contain 30 target valid rows plus the four documented invalid attempts.'
    }
    if (@($rows | Where-Object { $_.status -notin @('planned','collected','invalid') }).Count -gt 0) {
        throw 'The register has an unrecognized status.'
    }
    foreach ($scenario in $expectedScenarios) {
        $wanted = if ($scenario -eq 'S2') { @(1,2,3,4,5) } elseif ($scenario -in @('S0','S4b')) { @(1,2,3,4) } else { @(1,2,3) }
        foreach ($number in $wanted) {
            $id = 'linux-{0}-{1:D2}' -f $scenario, $number
            if (@($rows | Where-Object { $_.run_id -eq $id -and $_.scenario_id -eq $scenario -and [int]$_.replicate -eq $number }).Count -ne 1) {
                throw "Missing or duplicate register row: $id"
            }
        }
    }
    $otherInvalid = @($rows | Where-Object { $_.status -eq 'invalid' -and $_.run_id -notin @('linux-S2-01','linux-S2-02','linux-S0-02','linux-S4b-01') })
    if ($otherInvalid.Count -gt 0) {
        throw "An unreviewed invalid attempt exists: $(($otherInvalid.run_id) -join ', '). Preserve and assign a new ID before resuming."
    }
    foreach ($invalidId in @('linux-S2-01','linux-S2-02','linux-S0-02','linux-S4b-01')) {
        if (-not (Test-Path -LiteralPath (Join-Path $studyRoot "$invalidId\invalid-preservation.json") -PathType Leaf)) {
            throw "The $invalidId invalid-attempt preservation record is missing. Preserve the VM state before resuming."
        }
    }
    foreach ($row in @($rows | Where-Object { $_.status -eq 'collected' })) {
        $folder = Join-Path $studyRoot $row.run_id
        $manifestPath = Join-Path $folder 'run-manifest.json'
        $verificationPath = Join-Path $folder 'verification.json'
        $chainPath = Join-Path $folder 'disk-chain.json'
        if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf) -or
            -not (Test-Path -LiteralPath $verificationPath -PathType Leaf) -or
            -not (Test-Path -LiteralPath $chainPath -PathType Leaf)) {
            throw "Collected row $($row.run_id) is missing a manifest, verification, or disk-chain record."
        }
        $manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
        $verification = Get-Content -LiteralPath $verificationPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($manifest.run_id -ne $row.run_id -or $manifest.status -ne 'collected' -or
            $verification.all_checks_passed -ne $true -or
            $manifest.disk_chain_sha256 -ne (Get-FileHash -LiteralPath $chainPath -Algorithm SHA256).Hash.ToLowerInvariant()) {
            throw "Collected row $($row.run_id) does not match its verification or disk-chain hash."
        }
    }
    $planned = @($rows | Where-Object { $_.status -eq 'planned' })
    foreach ($row in $planned) {
        if (Test-Path -LiteralPath (Join-Path $studyRoot $row.run_id)) {
            throw "Planned row has an existing output folder: $($row.run_id). Review it before resuming."
        }
    }
    return $planned
}

$queue = @(Get-StudyQueue)
$remaining = @($queue | Select-Object -First $MaxRuns)
Write-Host "Formal matrix: $(@(Import-Csv -LiteralPath $registerPath | Where-Object status -eq 'collected').Count)/30 valid rows collected; $($queue.Count) planned."
if ($remaining.Count -eq 0) {
    Write-Host 'No planned rows remain. Review the register and scoring results.'
    return
}
Write-Host "Next rows: $(($remaining.run_id) -join ', ')"
if ($DryRun) { return }

$peerPath = (Resolve-Path -LiteralPath $PeerManifest -ErrorAction Stop).Path
& $preflightScript
if ($LASTEXITCODE -ne 0) { throw 'Fresh formal preflight failed. No row was started.' }
$preflight = @(Get-ChildItem -LiteralPath (Join-Path $projectRoot 'results\formal-preflight') -Filter 'preflight-*.json' -File |
    Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1)
if ($preflight.Count -ne 1 -or
    (Get-Content -LiteralPath $preflight[0].FullName -Raw -Encoding UTF8 | ConvertFrom-Json).ready_for_first_formal_run -ne $true) {
    throw 'The fresh preflight record is absent or not ready. No row was started.'
}
Write-Host "Fresh preflight: $($preflight[0].FullName)"

foreach ($item in $remaining) {
    $id = $item.run_id
    Write-Host "Starting $id; the run restores the v3 baseline and verifies its own evidence."
    try {
        & $runScript -Scenario $item.scenario_id -Replicate ([int]$item.replicate) -PeerManifest $peerPath
        if ($LASTEXITCODE -ne 0) { throw "Run command returned exit code $LASTEXITCODE." }
        $updated = @(Import-Csv -LiteralPath $registerPath | Where-Object { $_.run_id -eq $id })
        $manifest = Join-Path $studyRoot "$id\run-manifest.json"
        if ($updated.Count -ne 1 -or $updated[0].status -ne 'collected' -or
            -not (Test-Path -LiteralPath $manifest -PathType Leaf)) {
            throw 'The row did not reach collected with a run manifest.'
        }
        $runRecord = Get-Content -LiteralPath $manifest -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($runRecord.run_id -ne $id -or $runRecord.status -ne 'collected' -or
            -not $runRecord.post_snapshot_uuid -or -not $runRecord.disk_chain_sha256) {
            throw 'The final run manifest is incomplete.'
        }
        Write-Host "Completed $id; snapshot $($runRecord.post_snapshot_uuid)."
    } catch {
        throw "Batch stopped at $id. Preserve its current VM and evidence state; inspect the run folder before a new ID is assigned. $($_.Exception.Message)"
    }
}
Write-Host "Batch completed $($remaining.Count) row(s). Review results/run-register.csv before scoring."
