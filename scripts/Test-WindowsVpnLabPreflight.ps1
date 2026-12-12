param(
    [string]$VmName = '',
    [string]$OutputPath = 'results/windows-multi-vpn-preflight-20261112.json'
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$vboxCommand = Get-Command VBoxManage -ErrorAction SilentlyContinue
if ($vboxCommand) {
    $vboxPath = $vboxCommand.Source
} else {
    $vboxPath = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
}
$vboxPresent = Test-Path -LiteralPath $vboxPath -PathType Leaf
$registered = @()
$listError = $null
if ($vboxPresent) {
    try {
        $listOutput = & $vboxPath list vms 2>&1
        if ($LASTEXITCODE -ne 0) { throw "VBoxManage list vms exited $LASTEXITCODE" }
        foreach ($line in $listOutput) {
            if ($line -match '^"(.+)"\s+\{([0-9a-fA-F-]{36})\}$') {
                $registered += [ordered]@{ name = $matches[1]; uuid = $matches[2] }
            }
        }
    } catch {
        $listError = $_.Exception.Message
    }
}
$selected = $null
if ($VmName) {
    foreach ($vm in $registered) {
        if ($vm.name -eq $VmName) { $selected = $vm; break }
    }
}
$collectorPath = Join-Path $PSScriptRoot 'Collect-WindowsWireGuard.ps1'
$result = [ordered]@{
    created_utc = (Get-Date).ToUniversalTime().ToString('o')
    vm_name_requested = $VmName
    vboxmanage_path = $vboxPath
    vboxmanage_present = [bool]$vboxPresent
    vboxmanage_list_error = $listError
    registered_vms = @($registered)
    selected_vm_registered = [bool]($null -ne $selected)
    wireguard_collector_path = $collectorPath
    wireguard_collector_present = [bool](Test-Path -LiteralPath $collectorPath -PathType Leaf)
    windows_evidence_present = [bool]((Get-ChildItem -LiteralPath (Join-Path $projectRoot 'vm-data') -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^windows-' }).Count -gt 0)
    ready_for_vm_collection = [bool]($vboxPresent -and $null -eq $listError -and $null -ne $selected -and (Test-Path -LiteralPath $collectorPath -PathType Leaf))
    note = 'Read-only host preflight. A selected VM must still be verified as a dedicated Windows lab target; accounts, profile, peer, RAM tool and storage are separate gates.'
}
$target = if ([IO.Path]::IsPathRooted($OutputPath)) { $OutputPath } else { Join-Path $projectRoot $OutputPath }
$parent = Split-Path -Parent $target
if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
$result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $target -Encoding UTF8
Write-Output "Windows VPN preflight: $target"
Write-Output "Registered VMs: $($registered.Count); selected VM ready: $($result.ready_for_vm_collection)"
