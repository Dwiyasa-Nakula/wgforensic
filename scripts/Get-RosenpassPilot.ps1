[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$VmHost,
    [string]$VmUser = 'ubuntu',
    [string]$RunId = (Get-Date -Format 'yyyyMMdd-HHmmss'),
    [ValidateRange(10,600)][int]$ObserveSeconds = 180,
    [ValidateRange(1,5)][int]$MinEpochs = 2,
    [switch]$CopyOnly,
    [string]$ExistingRun
)

$ErrorActionPreference = 'Stop'
if ($CopyOnly) {
    if ([string]::IsNullOrWhiteSpace($ExistingRun)) { throw 'CopyOnly requires -ExistingRun.' }
    $RunId = $ExistingRun
}
if ($VmHost -notmatch '^[A-Za-z0-9.-]+$' -or $VmUser -notmatch '^[A-Za-z0-9_-]+$' -or
    $RunId -notmatch '^[A-Za-z0-9_-]+$') { throw 'Invalid host, user or run ID.' }
$root = Split-Path -Parent $PSScriptRoot
$destinationParent = Join-Path $root $(if ($CopyOnly) { 'vm-data\preserved' } else { 'vm-data' })
$destination = Join-Path $destinationParent "wg-rosenpass-$RunId"
if (Test-Path -LiteralPath $destination) { throw "Output already exists: $destination" }
$remote = "$VmUser@$VmHost"
$code = "/tmp/wg-rosenpass-code-$RunId"
$tools = "/tmp/wg-rosenpass-tools-$RunId"
$bundle = "/tmp/wg-rosenpass-$RunId"
$remoteExit = 0
New-Item -ItemType Directory -Path $destinationParent -Force | Out-Null
if (-not $CopyOnly) {
    & ssh $remote "mkdir -m 700 -- $code"
    if ($LASTEXITCODE -ne 0) { throw 'Could not create a fresh remote code folder.' }
    $sources = @('prepare-rosenpass.py', 'run-rosenpass-netlab.py', 'run-ubuntu-netlab.py') |
        ForEach-Object { Join-Path $PSScriptRoot $_ }
    & scp @sources "${remote}:$code/"
    if ($LASTEXITCODE -ne 0) { throw 'Could not upload Rosenpass pilot tools.' }
    Write-Host 'Preparing the pinned official Rosenpass v0.2.3 release in Ubuntu...'
    & ssh -tt $remote "sudo python3 $code/prepare-rosenpass.py --output $tools"
    if ($LASTEXITCODE -ne 0) { throw 'Rosenpass preparation failed; no network pilot was started. Preserve the console error.' }
    Write-Host "Starting the isolated pilot; observation window is $ObserveSeconds seconds."
    & ssh -tt $remote "sudo python3 $code/run-rosenpass-netlab.py $bundle --rosenpass $tools/rosenpass --provenance $tools/tool-provenance.json --observe-seconds $ObserveSeconds --min-epochs $MinEpochs"
    $remoteExit = $LASTEXITCODE
}
& ssh -tt $remote "sudo chown -R -- $VmUser $bundle"
if ($LASTEXITCODE -ne 0) { throw 'No readable pilot bundle; inspect the remote preflight error above.' }
& scp -p -r "${remote}:$bundle" $destinationParent
if ($LASTEXITCODE -ne 0) { throw "Pilot copy failed. Recover with -CopyOnly -ExistingRun $RunId" }
$manifest = Get-Content -LiteralPath (Join-Path $destination 'manifest.json') -Raw | ConvertFrom-Json
$safeRoot = [IO.Path]::GetFullPath($destination).TrimEnd('\') + '\'
foreach ($record in $manifest.files) {
    $file = [IO.Path]::GetFullPath((Join-Path $destination $record.path))
    if (-not $file.StartsWith($safeRoot, [StringComparison]::OrdinalIgnoreCase)) { throw 'Unsafe manifest path.' }
    if ((Get-Item -LiteralPath $file).Length -ne $record.size -or
        (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ine $record.sha256) {
        throw "Copied evidence differs from manifest: $($record.path)"
    }
}
[pscustomobject]@{
    transferred_utc = (Get-Date).ToUniversalTime().ToString('o')
    source = "${remote}:$bundle"
    remote_access_change = "sudo chown -R -- $VmUser $bundle"
    metadata_effect = 'Remote ownership/ctime changed; contents and file modification times preserved.'
    verified_files = @($manifest.files).Count
} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $destination 'transfer.json') -Encoding UTF8
if ($remoteExit -ne 0 -or $manifest.status -ne 'complete') {
    throw "Rosenpass pilot failed or was incomplete; diagnostic bundle copied to $destination"
}
Write-Host "Rosenpass evidence: $destination (verified $(@($manifest.files).Count) hashes)"
