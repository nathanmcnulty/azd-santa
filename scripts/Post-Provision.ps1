#Requires -Version 7.6
[CmdletBinding()]
param([switch] $UseExistingSession)

$ErrorActionPreference = 'Stop'

function Get-AzdSetting {
    param([Parameter(Mandatory)][string] $Name)
    $value = [Environment]::GetEnvironmentVariable($Name, 'Process')
    if (-not [string]::IsNullOrWhiteSpace($value)) { return $value }
    if (Get-Command azd -ErrorAction SilentlyContinue) {
        $value = (& azd env get-value $Name 2>$null | Select-Object -Last 1)
        if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($value) -and $value -ne 'null') { return ([string]$value).Trim() }
    }
    return $null
}
function Test-Enabled { param([string] $Value) return $Value -match '^(?i:true|1|yes|y|on)$' }
function Assert-Setting { param([string] $Name, [string] $Pattern = '.+') $value = Get-AzdSetting $Name; if ($value -notmatch $Pattern) { throw "Required AZD setting '$Name' is missing or invalid." }; return $value }

$publishIntune = Test-Enabled (Get-AzdSetting 'AZD_SANTA_DEPLOY_INTUNE_HEALTH_SCRIPT')
$deployProfiles = Test-Enabled (Get-AzdSetting 'AZD_SANTA_DEPLOY_INTUNE_PROFILES')
$deployPackage = Test-Enabled (Get-AzdSetting 'AZD_SANTA_DEPLOY_INTUNE_PACKAGE')
$publishLiveResponse = Test-Enabled (Get-AzdSetting 'AZD_SANTA_PUBLISH_LIVE_RESPONSE_LIBRARY')
$runLiveResponse = Test-Enabled (Get-AzdSetting 'AZD_SANTA_RUN_LIVE_RESPONSE_HEALTH')
$pilotPhase = Get-AzdSetting 'AZD_SANTA_PILOT_PHASE'
if ($pilotPhase -and $pilotPhase -cnotin @('stage','deploy')) { throw 'AZD_SANTA_PILOT_PHASE must be stage or deploy.' }
$stagePilot = $pilotPhase -ceq 'stage'
$deployStagedPilot = $pilotPhase -ceq 'deploy'
if ($stagePilot -and ($deployProfiles -or $deployPackage -or $publishIntune -or $publishLiveResponse -or $runLiveResponse)) {
    throw 'The stage phase requires all assignment and health publication flags to be disabled.'
}
if ($deployStagedPilot) { $deployProfiles = $true; $deployPackage = $true }

if (-not ($stagePilot -or $deployProfiles -or $deployPackage -or $publishIntune -or $publishLiveResponse -or $runLiveResponse)) {
    Write-Host 'No optional Santa Intune deployment or health channel is enabled.' -ForegroundColor DarkGray
    return
}
if ($runLiveResponse -and -not $publishLiveResponse) { throw 'AZD_SANTA_RUN_LIVE_RESPONSE_HEALTH requires AZD_SANTA_PUBLISH_LIVE_RESPONSE_LIBRARY=true.' }
if ($deployPackage -and -not $deployProfiles) { throw 'AZD_SANTA_DEPLOY_INTUNE_PACKAGE requires AZD_SANTA_DEPLOY_INTUNE_PROFILES=true for fresh exact-device readiness.' }

$tenantId = Assert-Setting 'AZURE_TENANT_ID' '^[0-9a-fA-F-]{36}$'
$environmentName = Get-AzdSetting 'AZURE_ENV_NAME'
if ([string]::IsNullOrWhiteSpace($environmentName)) { $environmentName = 'default' }
if ($environmentName -notmatch '^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$') { throw 'AZURE_ENV_NAME is not safe for a receipt path.' }
$profileStatus = Join-Path (Split-Path -Parent $PSScriptRoot) ".azure/$environmentName/santa-intune-profile-status.json"

$pilotLock = $null
$lockHeld = $false
try {
    if ($stagePilot -or $deployProfiles) {
        $pilotGroupId = Assert-Setting 'AZD_SANTA_PILOT_GROUP_ID' '^[0-9a-fA-F-]{36}$'
        $pilotGroupName = Assert-Setting 'AZD_SANTA_PILOT_GROUP_NAME'
        $deviceName = Assert-Setting 'AZD_SANTA_INTUNE_DEVICE_NAME' '^[A-Za-z0-9._-]{1,255}$'
        $intuneAccount = Assert-Setting 'AZD_SANTA_INTUNE_ACCOUNT' '^[^@\s]+@[^@\s]+$'
        $organization = Assert-Setting 'AZD_SANTA_ORGANIZATION'
        $receiptRoot = Split-Path -Parent $profileStatus
        $stagedPackageReceipt = Join-Path $receiptRoot 'santa-intune-package-stage.json'
        $stagedProfilesReceipt = Join-Path $receiptRoot 'santa-intune-profiles-stage.json'
        if ($stagePilot -or $deployStagedPilot) {
            $key = "azd-santa-$(([guid]$tenantId).ToString('D'))-$(([guid]$pilotGroupId).ToString('D'))"
            if ($IsWindows) { $key = 'Global\' + $key }
            $pilotLock = [Threading.Mutex]::new($false, $key)
            try { $lockHeld = $pilotLock.WaitOne(0) }
            catch [Threading.AbandonedMutexException] { $lockHeld = $true }
            if (-not $lockHeld) { throw 'Another azd operation on this host is using the pilot group.' }
        }
        if ($UseExistingSession) {
            $requiredScopes = @('DeviceManagementConfiguration.ReadWrite.All', 'Group.Read.All')
            if ($stagePilot -or $deployPackage) {
                $requiredScopes += 'DeviceManagementApps.ReadWrite.All'
            }
            if (-not $stagePilot) {
                $requiredScopes += @('DeviceManagementConfiguration.Read.All', 'DeviceManagementManagedDevices.Read.All', 'Device.Read.All')
            }
            $context = Get-MgContext -ErrorAction Stop
            if (-not $context -or $context.TenantId -ine $tenantId -or $context.Account -ine $intuneAccount -or
                $context.Environment -cne 'Global' -or [string]$context.AuthType -cnotin @('Delegated', 'UserProvidedAccessToken') -or
                @($requiredScopes | Where-Object { $_ -notin $context.Scopes }).Count -gt 0) {
                throw 'The existing Graph session does not match the selected pilot tenant and account with the required delegated scopes.'
            }
        }
        if ($stagePilot) {
            & (Join-Path $PSScriptRoot 'Invoke-SantaIntuneProfiles.ps1') `
                -TenantId $tenantId -PilotGroupId $pilotGroupId -ExpectedGroupDisplayName $pilotGroupName `
                -ExpectedDeviceName $deviceName -ExpectedAccount $intuneAccount -Organization $organization `
                -ReceiptPath $stagedProfilesReceipt -StageOnly -Apply -Confirm:$false
            & (Join-Path $PSScriptRoot 'Invoke-SantaIntunePackage.ps1') `
                -TenantId $tenantId -PilotGroupId $pilotGroupId -ExpectedPilotGroupName $pilotGroupName `
                -ExpectedDeviceName $deviceName -ExpectedAccount $intuneAccount `
                -ReceiptPath $stagedPackageReceipt -StageOnly -UseExistingSession:$UseExistingSession -Apply -Confirm:$false
            Write-Host 'Santa profiles and app are staged without assignments.'
            return
        }
        if ($deployStagedPilot) {
            & (Join-Path $PSScriptRoot 'Invoke-SantaIntunePackage.ps1') `
                -TenantId $tenantId -PilotGroupId $pilotGroupId -ExpectedPilotGroupName $pilotGroupName `
                -ExpectedDeviceName $deviceName -ExpectedAccount $intuneAccount `
                -StagedReceiptPath $stagedPackageReceipt -GroupScoped -VerifyStaged -UseExistingSession:$UseExistingSession -Apply
        }
        $allowProfileUpdate = Test-Enabled (Get-AzdSetting 'AZD_SANTA_ALLOW_PROFILE_UPDATE')
        $profileReceipt = Join-Path (Split-Path -Parent $PSScriptRoot) ".azure/$environmentName/santa-intune-profiles-receipt.json"
        & (Join-Path $PSScriptRoot 'Invoke-SantaIntuneProfiles.ps1') `
            -TenantId $tenantId -PilotGroupId $pilotGroupId -ExpectedGroupDisplayName $pilotGroupName `
            -ExpectedDeviceName $deviceName -ExpectedAccount $intuneAccount -Organization $organization `
            -ReceiptPath $profileReceipt -StagedReceiptPath $stagedProfilesReceipt -AllowProfileUpdate:$allowProfileUpdate -GroupScoped:$deployStagedPilot -Apply -Confirm:$false
        $status = & (Join-Path $PSScriptRoot 'Get-SantaIntuneProfileStatus.ps1') `
            -TenantId $tenantId -ExpectedAccount $intuneAccount -ExpectedDeviceName $deviceName `
            -ReceiptPath $profileReceipt -OutputPath $profileStatus -GroupScoped:$deployStagedPilot
        $status
        if ($deployStagedPilot -and -not $status.summary.deliveryReadiness) {
            Write-Warning 'Santa app assignment is blocked. Review the exact-device profile status, then rerun azd up after readiness is proven.'
            return
        }
    }

    if ($deployPackage) {
        $root = Split-Path -Parent $PSScriptRoot
        $lock = Get-Content (Join-Path $root 'package/santa.lock.json') -Raw | ConvertFrom-Json
        & (Join-Path $PSScriptRoot 'Invoke-SantaIntunePackage.ps1') `
            -PackagePath (Join-Path $root "package/vendor/$($lock.package.assetName)") `
            -PackageVerificationReceiptPath (Join-Path $root "package/verification/santa-$($lock.release.tag).json") `
            -ProfileStatusPath $profileStatus `
            -TenantId $tenantId -PilotGroupId $pilotGroupId -ExpectedPilotGroupName $pilotGroupName `
            -ExpectedDeviceName $deviceName -ExpectedAccount $intuneAccount `
            -ReceiptPath (Join-Path $root ".azure/$environmentName/santa-intune-package-receipt.json") `
            -StagedReceiptPath $stagedPackageReceipt -GroupScoped:$deployStagedPilot -UseExistingSession:$UseExistingSession -Apply -Confirm:$false
    }
} finally {
    if ($lockHeld) { $pilotLock.ReleaseMutex() }
    if ($pilotLock) { $pilotLock.Dispose() }
}

if ($publishIntune) {
    & (Join-Path $PSScriptRoot 'Publish-SantaIntuneHealthScript.ps1') `
        -TenantId $tenantId `
        -PilotGroupId (Assert-Setting 'AZD_SANTA_PILOT_GROUP_ID' '^[0-9a-fA-F-]{36}$') `
        -ExpectedGroupDisplayName (Assert-Setting 'AZD_SANTA_PILOT_GROUP_NAME') `
        -ExpectedDeviceName (Assert-Setting 'AZD_SANTA_INTUNE_DEVICE_NAME' '^[A-Za-z0-9._-]{1,255}$') `
        -ExpectedAccount (Assert-Setting 'AZD_SANTA_INTUNE_ACCOUNT' '^[^@\s]+@[^@\s]+$') `
        -EnvironmentName $environmentName -Apply -Confirm:$false
    & (Join-Path $PSScriptRoot 'Get-SantaIntuneHealthStatus.ps1') `
        -TenantId $tenantId `
        -ExpectedAccount (Assert-Setting 'AZD_SANTA_INTUNE_ACCOUNT' '^[^@\s]+@[^@\s]+$') `
        -EnvironmentName $environmentName
}

if ($publishLiveResponse) {
    $mdeAccount = Assert-Setting 'AZD_SANTA_MDE_ACCOUNT' '^[^@\s]+@[^@\s]+$'
    & (Join-Path $PSScriptRoot 'Publish-SantaLiveResponseScript.ps1') `
        -ExpectedTenantId $tenantId -ExpectedAccount $mdeAccount `
        -EnvironmentName $environmentName -Apply -Confirm:$false
    if ($runLiveResponse) {
        & (Join-Path $PSScriptRoot 'Invoke-SantaLiveResponseHealth.ps1') `
            -MachineId (Assert-Setting 'AZD_SANTA_MDE_MACHINE_ID' '^[0-9a-fA-F]{40}$') `
            -ExpectedMachineName (Assert-Setting 'AZD_SANTA_MDE_MACHINE_NAME' '^[A-Za-z0-9._-]{1,255}$') `
            -ExpectedTenantId $tenantId -ExpectedAccount $mdeAccount `
            -EnvironmentName $environmentName -ReuseReceipt -Apply -Confirm:$false
    }
}
