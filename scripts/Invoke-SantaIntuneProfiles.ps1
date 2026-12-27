#Requires -Version 7.6
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][string] $TenantId,
    [Parameter(Mandatory)][string] $PilotGroupId,
    [Parameter(Mandatory)][string] $ExpectedGroupDisplayName,
    [Parameter(Mandatory)][string] $ExpectedDeviceName,
    [Parameter(Mandatory)][string] $ExpectedAccount,
    [string] $Organization,
    [switch] $AllowProfileUpdate,
    [switch] $AllowSyncRemoval,
    [switch] $StageOnly,
    [switch] $GroupScoped,
    [string] $StagedReceiptPath,
    [switch] $Apply,
    [string] $ReceiptPath = (Join-Path (Split-Path -Parent $PSScriptRoot) '.azure/azd-santa/intune-profiles-receipt.json')
)

Set-StrictMode -Version Latest
if ($StageOnly -and -not $PSBoundParameters.ContainsKey('ReceiptPath')) {
    $ReceiptPath = Join-Path (Split-Path -Parent $PSScriptRoot) '.azure/azd-santa/intune-profiles-stage.json'
}

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $PSScriptRoot 'Santa.Template.psm1') -Force
if (-not $PSBoundParameters.ContainsKey('Organization')) { $Organization = Get-SantaDefaultOrganization }
$providerChecks=Import-Module (Join-Path $PSScriptRoot 'Santa.ProviderPlan.psm1') -PassThru -Force

function Invoke-GraphJson {
    param(
        [Parameter(Mandatory)][ValidateSet('GET','POST','PATCH')][string] $Method,
        [Parameter(Mandatory)][string] $Uri,
        [object] $Body
    )
    $parameters = @{ Method = $Method; Uri = $Uri; OutputType = 'PSObject' }
    if ($null -ne $Body) {
        $parameters.Body = $Body | ConvertTo-Json -Depth 20 -Compress
        $parameters.ContentType = 'application/json'
    }
    return Invoke-MgGraphRequest @parameters
}
function Get-RemoteProperty {
    param([Parameter(Mandatory)][object] $Object, [Parameter(Mandatory)][string] $Name)
    $property = $Object.PSObject.Properties[$Name]
    if ($property) { return [string] $property.Value }
    return ''
}
function Test-EquivalentPayload {
    param([Parameter(Mandatory)][string] $Remote, [Parameter(Mandatory)][string] $Desired)
    try {
        $remoteText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Remote))
        $desiredText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Desired))
        return $remoteText.TrimEnd([char[]]@("`r", "`n")) -ceq $desiredText.TrimEnd([char[]]@("`r", "`n"))
    }
    catch { return $false }
}

$liveProfilePath = Join-Path $root 'out/intune-profiles'
$profilePaths = New-SantaProfileSet -Organization $Organization -OutputPath $liveProfilePath
Test-SantaProfileSet -ProfilePath $liveProfilePath | Out-Null
$lock = Get-SantaLock
$groupSuffix = ''
if ($StageOnly -or $GroupScoped) {
    $groupKey = ([guid]$PilotGroupId).ToString('D')
    if ($groupKey -eq '00000000-0000-0000-0000-000000000000') { throw 'A nonzero pilot group ID is required.' }
    $groupSuffix = " [$groupKey]"
}
$desired = @(
    foreach ($profilePath in $profilePaths) {
        $fileName = Split-Path -Leaf $profilePath
        $profileId = $fileName -replace '^\d+-','' -replace '\.mobileconfig$',''
        [pscustomobject]@{
            id = $profileId
            fileName = $fileName
            required = $profileId -ne 'notifications'
            displayName = "Santa $($lock.release.tag) - $profileId$groupSuffix"
            description = "[azd-santa:$($lock.release.tag):$profileId]$groupSuffix Template-owned Intune profile."
            payload = [Convert]::ToBase64String([IO.File]::ReadAllBytes($profilePath))
        }
    }
)

if ($GroupScoped -and -not $StageOnly) {
    if (-not $StagedReceiptPath) { throw 'The profile stage receipt is required.' }
    $staged = Get-Content -LiteralPath $StagedReceiptPath -Raw | ConvertFrom-Json
    if ($staged.schemaVersion -cne '1.0' -or $staged.tenantId -ine $TenantId -or $staged.account -ine $ExpectedAccount -or
        $staged.release -cne $lock.release.tag -or $staged.pilotGroup.id -ine $PilotGroupId -or
        $staged.pilotGroup.displayName -cne $ExpectedGroupDisplayName -or $staged.pilotGroup.deviceName -cne $ExpectedDeviceName -or
        $staged.pilotGroup.staged -isnot [bool] -or -not $staged.pilotGroup.staged -or
        $staged.profiles -isnot [array] -or $staged.profiles.Count -ne $desired.Count) {
        throw 'The profile stage receipt does not match the selected pilot.'
    }
}

if (-not $Apply) {
    [pscustomobject]@{
        mode = 'what-if'
        tenantId = $TenantId
        pilotGroupId = $PilotGroupId
        expectedGroupDisplayName = $ExpectedGroupDisplayName
        expectedDeviceName = $ExpectedDeviceName
        expectedAccount = $ExpectedAccount
        allowProfileUpdate = [bool] $AllowProfileUpdate
        profiles = @($desired | Select-Object id,displayName,fileName,required)
        mutations = if ($StageOnly) { @('create or verify five unassigned custom profiles') } else { @('create-or-update five custom profiles','assign each profile only to the verified pilot group') }
        packageUpload = 'blocked-pending-macOS-verification'
    } | ConvertTo-Json -Depth 10
    return
}

$requiredScopes = @('DeviceManagementConfiguration.ReadWrite.All','Group.Read.All')
$context = Get-MgContext -ErrorAction SilentlyContinue
if (-not $context -or $context.TenantId -ne $TenantId -or @($requiredScopes | Where-Object { $_ -notin $context.Scopes }).Count -gt 0) {
    Connect-MgGraph -TenantId $TenantId -Scopes $requiredScopes -ContextScope CurrentUser -NoWelcome
    $context = Get-MgContext
}
if ($context.TenantId -ne $TenantId) { throw "Authenticated tenant '$($context.TenantId)' does not match '$TenantId'." }
if ($context.Account -ne $ExpectedAccount) { throw "Authenticated account '$($context.Account)' does not match '$ExpectedAccount'." }
foreach ($scope in $requiredScopes) { if ($scope -notin $context.Scopes) { throw "Missing required delegated scope '$scope'." } }

$group = Invoke-GraphJson -Method GET -Uri "/v1.0/groups/${PilotGroupId}?`$select=id,displayName,securityEnabled,mailEnabled,groupTypes,membershipRule" -Body $null
if (($StageOnly -or $GroupScoped) -and ($group.id -ine $PilotGroupId -or $group.securityEnabled -ne $true -or $group.mailEnabled -ne $false -or $group.groupTypes -isnot [array] -or $group.groupTypes.Count -ne 0)) {
    throw 'The selected pilot group is not the exact static security group.'
}
if ($group.displayName -ne $ExpectedGroupDisplayName) { throw "Pilot group name drift: expected '$ExpectedGroupDisplayName', found '$($group.displayName)'." }
if (-not $group.securityEnabled -or $group.mailEnabled) { throw 'Pilot target must be a security-enabled, non-mail-enabled group.' }
if ('DynamicMembership' -in @($group.groupTypes) -or $group.membershipRule) { throw 'Pilot group must have static membership.' }
function Get-VerifiedPilotMember {
    $members = Invoke-GraphJson -Method GET -Uri "/v1.0/groups/$PilotGroupId/members?`$select=id,displayName,deviceId,operatingSystem,operatingSystemVersion,userPrincipalName&`$top=100" -Body $null
    if ($null -ne $members.PSObject.Properties['@odata.nextLink']) { throw 'Pilot group membership is incomplete: Graph returned @odata.nextLink.' }
    if (@($members.value).Count -ne 1) { throw "Pilot group must contain exactly one member; found $(@($members.value).Count)." }
    $pilotMember = @($members.value)[0]
    if ($pilotMember.'@odata.type' -ne '#microsoft.graph.device' -or $pilotMember.displayName -cne $ExpectedDeviceName -or $pilotMember.operatingSystem -notmatch '^Mac') {
        throw "Pilot group member must be the exact macOS device '$ExpectedDeviceName'."
    }
    return $pilotMember
}

$pilotMember = if (-not $StageOnly) { Get-VerifiedPilotMember }
$allProfiles = Invoke-GraphJson -Method GET -Uri "/v1.0/deviceManagement/deviceConfigurations?`$select=id,displayName,description,lastModifiedDateTime&`$top=999" -Body $null
if ($StageOnly -or $GroupScoped) { Assert-SantaAssignmentCollection -Response $allProfiles }
if (Get-RemoteProperty -Object $allProfiles -Name '@odata.nextLink') { throw 'Intune profile inventory is paginated; refusing an incomplete collision check.' }
$preflight = @(
    foreach ($profileSpec in $desired) {
        $sameName = @($allProfiles.value | Where-Object displayName -eq $profileSpec.displayName)
        $owned = @($sameName | Where-Object description -eq $profileSpec.description)
        if ($sameName.Count -ne $owned.Count) { throw "An unowned Intune profile already uses '$($profileSpec.displayName)'. Refusing to overwrite it." }
        if ($owned.Count -gt 1) { throw "Multiple template-owned profiles match '$($profileSpec.displayName)'. Resolve duplicates before continuing." }
        $remote = if ($owned.Count -eq 1) { $owned[0] } else { $null }
        $assignments = @()
        if ($remote) {
            $remote = Invoke-GraphJson -Method GET -Uri "/v1.0/deviceManagement/deviceConfigurations/$($remote.id)" -Body $null
            if ($remote.'@odata.type' -ne '#microsoft.graph.macOSCustomConfiguration' -or $remote.description -cne $profileSpec.description) {
                throw "Profile '$($remote.id)' is not the expected template-owned macOS custom configuration."
            }
            $assignmentResult = Invoke-GraphJson -Method GET -Uri "/v1.0/deviceManagement/deviceConfigurations/$($remote.id)/assignments" -Body $null
            Assert-SantaAssignmentCollection -Response $assignmentResult
            $assignments = $assignmentResult.value
            if ($StageOnly -and $assignments.Count -ne 0) { throw 'Cannot stage a profile that already has assignments.' }
            if ($assignments.Count -gt 1 -or ($assignments.Count -eq 1 -and
                -not (Test-SantaPilotAssignment -Assignment $assignments[0] -GroupId $PilotGroupId))) {
                throw "Profile '$($remote.id)' has an assignment outside the authorized pilot group."
            }
        }
        $action = if (-not $remote) { 'create' }
            elseif ((Test-EquivalentPayload -Remote (Get-RemoteProperty -Object $remote -Name 'payload') -Desired $profileSpec.payload) -and
                (Get-RemoteProperty -Object $remote -Name 'payloadName') -ceq $profileSpec.fileName -and
                (Get-RemoteProperty -Object $remote -Name 'payloadFileName') -ceq $profileSpec.fileName) { 'verify' }
            else { 'update' }
        if ($GroupScoped -and -not $StageOnly) {
            $record = @($staged.profiles | Where-Object id -CEQ $profileSpec.id)
            if ($record.Count -ne 1 -or $action -cne 'verify' -or $null -ne $record[0].assignmentGroupId -or
                $record[0].displayName -cne $profileSpec.displayName -or $record[0].objectId -ine $remote.id) {
                throw "Staged profile '$($profileSpec.id)' is missing, replaced, or modified."
            }
        }
        if($profileSpec.id -ceq 'configuration' -and $action -ceq 'update') {
            & $providerChecks {param($payload,$allowed) Assert-SantaBaselineSyncRemoval $payload $allowed} (Get-RemoteProperty -Object $remote -Name 'payload') ([bool]$AllowSyncRemoval)
        }
        [pscustomobject]@{ spec = $profileSpec; remote = $remote; assigned = $assignments.Count -eq 1; action = $action }
    }
)
$updates = @($preflight | Where-Object action -eq 'update')
if ($updates.Count -gt 0 -and ($StageOnly -or -not $AllowProfileUpdate)) {
    throw "Existing profile payload drift requires -AllowProfileUpdate after review: $($updates.spec.id -join ', '). No Intune changes were made."
}
$receipt = [ordered]@{
    schemaVersion = '1.0'
    tenantId = $TenantId
    account = $context.Account
    release = $lock.release.tag
    pilotGroup = if ($StageOnly) { [ordered]@{ id = $group.id; displayName = $group.displayName; deviceName = $ExpectedDeviceName; staged = $true } } else { [ordered]@{ id = $group.id; displayName = $group.displayName; memberId = $pilotMember.id; memberDisplayName = $pilotMember.displayName; operatingSystem = $pilotMember.operatingSystem; operatingSystemVersion = Get-RemoteProperty -Object $pilotMember -Name operatingSystemVersion } }
    appliedAt = [DateTimeOffset]::UtcNow.ToString('o')
    profiles = @()
    package = [ordered]@{ status = 'unknown'; reason = 'Profile apply does not prove package absence; inspect package separately before cleanup.' }
}

New-Item -ItemType Directory -Path (Split-Path -Parent $ReceiptPath) -Force | Out-Null
foreach ($item in $preflight) {
    $profileSpec = $item.spec
    $body = [ordered]@{
        '@odata.type' = '#microsoft.graph.macOSCustomConfiguration'
        displayName = $profileSpec.displayName
        description = $profileSpec.description
        payloadName = $profileSpec.fileName
        payloadFileName = $profileSpec.fileName
        payload = $profileSpec.payload
    }
    $action = $item.action
    $operation = if ($StageOnly) { "$action unassigned Intune profile" } else { "$action and assign Intune profile" }
    if (-not $PSCmdlet.ShouldProcess("$($profileSpec.displayName) -> $($group.displayName)", $operation)) { continue }
    if ($action -eq 'create') {
        $remote = Invoke-GraphJson -Method POST -Uri '/v1.0/deviceManagement/deviceConfigurations' -Body $body
    } elseif ($action -eq 'update') {
        $remote = $item.remote
        Invoke-GraphJson -Method PATCH -Uri "/v1.0/deviceManagement/deviceConfigurations/$($remote.id)" -Body $body | Out-Null
    } else {
        $remote = $item.remote
    }
    $needsAssignment = -not $StageOnly -and (-not $item.assigned -or $action -eq 'update')
    if ($GroupScoped -and -not $StageOnly) {
        $freshGroup = Invoke-GraphJson -Method GET -Uri "/v1.0/groups/${PilotGroupId}?`$select=id,displayName,securityEnabled,mailEnabled,groupTypes,membershipRule" -Body $null
        if ($freshGroup.id -ine $PilotGroupId -or $freshGroup.displayName -cne $ExpectedGroupDisplayName -or
            $freshGroup.securityEnabled -ne $true -or $freshGroup.mailEnabled -ne $false -or
            $freshGroup.groupTypes -isnot [array] -or $freshGroup.groupTypes.Count -ne 0 -or $freshGroup.membershipRule) {
            throw 'Pilot group changed before assignment.'
        }
        $freshMember = Get-VerifiedPilotMember
        if ($freshMember.id -ine $pilotMember.id -or $freshMember.deviceId -ine $pilotMember.deviceId) {
            throw 'Pilot membership changed before assigning the profile.'
        }
        $current = Invoke-GraphJson -Method GET -Uri "/v1.0/deviceManagement/deviceConfigurations/$($remote.id)/assignments" -Body $null
        Assert-SantaAssignmentCollection -Response $current
        if ($current.value.Count -gt 1 -or ($current.value.Count -eq 1 -and
                -not (Test-SantaPilotAssignment -Assignment $current.value[0] -GroupId $PilotGroupId))) {
            throw 'Profile assignments changed before the write.'
        }
        $needsAssignment = $current.value.Count -eq 0
    }
    if ($needsAssignment) {
        $assignmentBody = @{ assignments = @(@{ '@odata.type' = '#microsoft.graph.deviceConfigurationAssignment'; target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = $PilotGroupId } }) }
        Invoke-GraphJson -Method POST -Uri "/v1.0/deviceManagement/deviceConfigurations/$($remote.id)/assign" -Body $assignmentBody | Out-Null
    }
    $verifiedAssignments = Invoke-GraphJson -Method GET -Uri "/v1.0/deviceManagement/deviceConfigurations/$($remote.id)/assignments" -Body $null
    Assert-SantaAssignmentCollection -Response $verifiedAssignments
    if ($StageOnly -and $verifiedAssignments.value.Count -ne 0) { throw 'Staged profile has an unexpected assignment.' }
    if (-not $StageOnly -and ($verifiedAssignments.value.Count -ne 1 -or -not (Test-SantaPilotAssignment -Assignment $verifiedAssignments.value[0] -GroupId $PilotGroupId))) {
        throw "Assignment verification failed for '$($remote.id)'."
    }
    $receipt.profiles += [ordered]@{ id = $profileSpec.id; objectId = $remote.id; displayName = $profileSpec.displayName; action = $action; assignmentGroupId = if (-not $StageOnly) { $PilotGroupId } }
    [IO.File]::WriteAllText($ReceiptPath, (($receipt | ConvertTo-Json -Depth 20) + [Environment]::NewLine), [Text.UTF8Encoding]::new($false))
}

if ($receipt.profiles.Count -ne $desired.Count) { throw "Only $($receipt.profiles.Count) of $($desired.Count) profiles were applied." }
$receipt | ConvertTo-Json -Depth 20
