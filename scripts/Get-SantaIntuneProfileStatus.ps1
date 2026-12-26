#Requires -Version 7.6
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $TenantId,
    [Parameter(Mandatory)][string] $ExpectedAccount,
    [Parameter(Mandatory)][string] $ExpectedDeviceName,
    [string] $ReceiptPath = (Join-Path (Split-Path -Parent $PSScriptRoot) '.azure/azd-santa/intune-profiles-receipt.json'),
    [string] $OutputPath = (Join-Path (Split-Path -Parent $PSScriptRoot) '.azure/azd-santa/intune-profile-status.json'),
    [switch] $GroupScoped,
    [switch] $UseExistingSession
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $PSScriptRoot 'Santa.Template.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'Santa.GraphReadContext.psm1')

function Invoke-GraphRead {
    param([Parameter(Mandatory)][string] $Uri)
    return Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType PSObject
}
function Test-SantaThrottle {
    param([Parameter(Mandatory)][Exception] $Cause)
    # Graph SDK can aggregate several failed retries. Every failure must be 429.
    if ($Cause -is [AggregateException]) {
        foreach ($failure in $Cause.InnerExceptions) {
            if (-not (Test-SantaThrottle -Cause $failure)) { return $false }
        }
        return $Cause.InnerExceptions.Count -gt 0
    }
    $code = $Cause.PSObject.Properties['ResponseStatusCode']?.Value ?? $Cause.PSObject.Properties['StatusCode']?.Value
    if ($null -eq $code -and $Cause.InnerException) { return Test-SantaThrottle -Cause $Cause.InnerException }
    return ($code -is [int] -or $code -is [Net.HttpStatusCode]) -and [int] $code -eq 429
}

function Get-SantaDevicePolicyReport {
    param([Parameter(Mandatory)][guid] $DeviceId, [Parameter(Mandatory)][string] $DeviceName)
    # Request the observed device report shape. Neither template version nor the
    # report event time establishes that the current configuration was applied.
    $columns = @('PolicyId','PolicyName','IntuneDeviceId','DeviceName','PolicyStatus','PspdpuLastModifiedTimeUtc','TemplateVersion','ReportStatus')
    $body = @{
        filter = "(IntuneDeviceId eq '$DeviceId') and (PolicyBaseTypeName eq 'Microsoft.Management.Services.Api.DeviceConfiguration')"
        select = $columns
        top = 50
        skip = 0
    } | ConvertTo-Json -Compress
    $json = Invoke-MgGraphRequest -Method POST -Uri '/beta/deviceManagement/reports/getConfigurationPoliciesReportForDevice' `
        -ContentType 'application/json' -Body $body -OutputType Json
    if ($json -isnot [string]) { throw 'Expected an inline device policy report.' }
    $result = ConvertFrom-Json -InputObject $json -DateKind String -NoEnumerate
    if ($result -isnot [pscustomobject] -or $result.PSObject.Properties['@odata.nextLink'] -or
        $result.Schema -isnot [array] -or $result.Values -isnot [array] -or
        ($result.TotalRowCount -isnot [int] -and $result.TotalRowCount -isnot [long]) -or
        $result.TotalRowCount -gt 50 -or $result.TotalRowCount -ne $result.Values.Count) {
        throw 'Incomplete device policy report.'
    }
    $index = @{}
    foreach ($field in $result.Schema) {
        if ($field.Column -isnot [string] -or [string]::IsNullOrWhiteSpace($field.Column) -or $index.ContainsKey($field.Column)) {
            throw 'Invalid device policy report column.'
        }
        $index[$field.Column] = $index.Count
    }
    foreach ($column in $columns) {
        if ($column -cnotin $index.Keys) { throw 'Missing device policy report column.' }
    }
    foreach ($values in $result.Values) {
        if ($values -isnot [array] -or $values.Count -ne $index.Count) { throw 'Malformed device policy report row.' }
        foreach ($column in 'PolicyId','PolicyName','IntuneDeviceId','DeviceName','ReportStatus') {
            $value = $values[$index[$column]]
            if ($value -isnot [string] -or [string]::IsNullOrWhiteSpace($value)) { throw 'Invalid device policy report value.' }
        }
        $status = $values[$index.PolicyStatus]
        if (($status -isnot [long] -and $status -isnot [int]) -or
            $values[$index.IntuneDeviceId] -ine $DeviceId.ToString() -or $values[$index.DeviceName] -cne $DeviceName) {
            throw 'Invalid device policy status or enrollment.'
        }
        [pscustomobject]@{
            policyId = $values[$index.PolicyId]
            policyName = $values[$index.PolicyName]
            intuneDeviceId = $values[$index.IntuneDeviceId]
            deviceName = $values[$index.DeviceName]
            policyStatus = $status
            reportStatus = $values[$index.ReportStatus]
        }
    }
}

function Get-SantaDeviceStatuses {
    param([Parameter(Mandatory)][string] $ObjectId, [Parameter(Mandatory)][uri] $GraphBaseUri)
    if ($GraphBaseUri.Scheme -cne 'https' -or $GraphBaseUri.UserInfo -or
        $GraphBaseUri.AbsolutePath -cne '/' -or $GraphBaseUri.Fragment) {
        throw 'The selected Graph environment did not provide an HTTPS origin.'
    }
    $expectedPath = "/v1.0/deviceManagement/deviceConfigurations/$ObjectId/deviceStatuses"
    $uri = "${expectedPath}?`$top=100"
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $rows = [System.Collections.Generic.List[object]]::new()
    for ($page = 0; $page -lt 1000; $page++) {
        if (-not $seen.Add($uri)) { throw "Device status pagination cycled for profile '$ObjectId'." }
        $result = Invoke-GraphRead -Uri $uri
        if ($null -eq $result -or $null -eq $result.PSObject.Properties['value'] -or $result.value -isnot [array]) {
            throw "Device status page for profile '$ObjectId' did not contain an array."
        }
        foreach ($row in $result.value) {
            if ($null -eq $row -or $row -isnot [psobject]) { throw "Device status page for profile '$ObjectId' contained an invalid row." }
            $rows.Add($row)
        }
        $nextLink = $result.PSObject.Properties['@odata.nextLink']
        if (-not $nextLink -or [string]::IsNullOrWhiteSpace([string]$nextLink.Value)) { return $rows.ToArray() }
        [uri]$nextUri = $null
        if (-not [uri]::TryCreate([string]$nextLink.Value, [UriKind]::Absolute, [ref]$nextUri) -or
            $nextUri.Scheme -cne 'https' -or $nextUri.Host -cne $GraphBaseUri.Host -or
            $nextUri.Port -ne $GraphBaseUri.Port -or $nextUri.UserInfo -or $nextUri.Fragment -or
            $nextUri.AbsolutePath -ine $expectedPath) {
            throw "Device status continuation URL for profile '$ObjectId' is outside the expected Graph collection."
        }
        $uri = $nextUri.AbsoluteUri
    }
    throw "Device status pagination exceeded 1000 pages for profile '$ObjectId'."
}
function Test-ExactPilotAssignment {
    param([Parameter(Mandatory)][object] $Assignment, [Parameter(Mandatory)][string] $GroupId)
    $target = $Assignment.target
    if (-not $target -or $target.'@odata.type' -ne '#microsoft.graph.groupAssignmentTarget' -or $target.groupId -ne $GroupId) { return $false }
    $filterId = $target.PSObject.Properties['deviceAndAppManagementAssignmentFilterId']
    $filterType = $target.PSObject.Properties['deviceAndAppManagementAssignmentFilterType']
    return (-not $filterId -or -not $filterId.Value) -and (-not $filterType -or $filterType.Value -in @($null, 'none'))
}

$receiptSchema = Join-Path $root 'schemas/intune-profile-receipt.schema.json'
$receiptRaw = Get-Content -LiteralPath $ReceiptPath -Raw
if (-not ($receiptRaw | Test-Json -SchemaFile $receiptSchema -ErrorAction Stop)) {
    throw 'Intune profile receipt does not satisfy its schema.'
}
$receipt = $receiptRaw | ConvertFrom-Json
$lock = Get-SantaLock
$manifest = Get-ProfileManifest
if ([string] $receipt.tenantId -cne $TenantId) { throw 'Receipt tenant does not match the requested tenant.' }
if ([string] $receipt.release -cne [string] $lock.release.tag) { throw 'Receipt release does not match the release lock.' }
$expectedIds = @($manifest.profiles | Sort-Object order | ForEach-Object { [string] $_.id })
$receiptIds = @($receipt.profiles | ForEach-Object { [string] $_.id })
if ((($expectedIds | Sort-Object) -join '|') -cne (($receiptIds | Sort-Object) -join '|') -or @($receiptIds | Sort-Object -Unique).Count -ne $expectedIds.Count) {
    throw 'Receipt does not contain the exact unique profile set.'
}
foreach ($receiptProfile in @($receipt.profiles)) {
    if ([string] $receiptProfile.assignmentGroupId -cne [string] $receipt.pilotGroup.id) {
        throw "Receipt profile '$($receiptProfile.id)' is scoped outside the recorded pilot group."
    }
}
if ([string]::IsNullOrWhiteSpace([string] $receipt.pilotGroup.memberId)) {
    throw 'Receipt does not identify the exact Entra pilot device member.'
}

$requiredScopes = @('DeviceManagementConfiguration.Read.All','DeviceManagementManagedDevices.Read.All','Device.Read.All','Group.Read.All')
if ($UseExistingSession) {
    try { $context = Get-MgContext -ErrorAction Stop }
    catch { throw 'SantaGraph.ContextUnavailable: Check Microsoft.Graph.Authentication in the existing signed-in PowerShell session.' }
    Assert-SantaGraphReadContext -Context $context -TenantId $TenantId -ExpectedAccount $ExpectedAccount -Scopes $requiredScopes
} else {
    $context = Get-MgContext -ErrorAction SilentlyContinue
    if (-not $context -or $context.TenantId -ne $TenantId -or @($requiredScopes | Where-Object { $_ -notin $context.Scopes }).Count -gt 0) {
        Connect-MgGraph -TenantId $TenantId -Scopes $requiredScopes -ContextScope CurrentUser -NoWelcome
        $context = Get-MgContext
    }
    if ($context.TenantId -ne $TenantId) { throw "Authenticated tenant '$($context.TenantId)' does not match '$TenantId'." }
    if ($context.Account -ine $ExpectedAccount) { throw "Authenticated account '$($context.Account)' does not match '$ExpectedAccount'." }
    foreach ($requiredScope in $requiredScopes) {
        if ($requiredScope -notin $context.Scopes) { throw "Missing required delegated scope '$requiredScope'." }
    }
}
$graphEnvironment = @(Get-MgEnvironment | Where-Object Name -CEQ $context.Environment)
if ($graphEnvironment.Count -ne 1) { throw "The selected Graph environment '$($context.Environment)' is unavailable." }
$graphBaseUri = [uri] $graphEnvironment[0].GraphEndpoint

$group = Invoke-GraphRead -Uri "/v1.0/groups/$($receipt.pilotGroup.id)?`$select=id,displayName"
if ([string] $group.id -cne [string] $receipt.pilotGroup.id -or [string] $group.displayName -cne [string] $receipt.pilotGroup.displayName) {
    throw 'Pilot group no longer matches its receipt identity.'
}
$members = Invoke-GraphRead -Uri "/v1.0/groups/$($receipt.pilotGroup.id)/members?`$select=id,displayName,deviceId,operatingSystem,operatingSystemVersion&`$top=100"
if ($null -ne $members.PSObject.Properties['@odata.nextLink']) { throw 'Pilot group membership is incomplete: Graph returned @odata.nextLink.' }
if (@($members.value).Count -ne 1) { throw "Pilot group must still contain exactly one member; found $(@($members.value).Count)." }
$groupMember = @($members.value)[0]
if ([string] $groupMember.id -cne [string] $receipt.pilotGroup.memberId -or [string] $groupMember.'@odata.type' -cne '#microsoft.graph.device') {
    throw 'Pilot group member no longer matches the recorded Entra device.'
}
$entraDevice = Invoke-GraphRead -Uri "/v1.0/devices/$($groupMember.id)?`$select=id,deviceId,displayName,operatingSystem,operatingSystemVersion,accountEnabled"
if (-not [bool] $entraDevice.accountEnabled -or [string] $entraDevice.displayName -cne $ExpectedDeviceName) {
    throw "Entra pilot device does not match enabled device '$ExpectedDeviceName'."
}
$managedDevices = Invoke-GraphRead -Uri "/beta/deviceManagement/managedDevices?`$filter=azureADDeviceId eq '$($entraDevice.deviceId)'&`$top=100"
if ($null -ne $managedDevices.PSObject.Properties['@odata.nextLink']) { throw 'Pilot managed-device lookup is incomplete: Graph returned @odata.nextLink.' }
if (@($managedDevices.value).Count -ne 1) { throw "Expected one Intune managed-device match for the pilot; found $(@($managedDevices.value).Count)." }
$managedDevice = @($managedDevices.value)[0]
if ([string] $managedDevice.deviceName -cne $ExpectedDeviceName -or [string] $managedDevice.operatingSystem -ine 'macOS') {
    throw "Intune pilot device does not match macOS device '$ExpectedDeviceName'."
}
$policyRows = $null
try {
    $deviceConfigurationStates = Invoke-GraphRead -Uri "/beta/deviceManagement/managedDevices/$($managedDevice.id)/deviceConfigurationStates?`$top=200"
} catch {
    if (-not (Test-SantaThrottle -Cause $_.Exception)) { throw }
    $policyRows = @(Get-SantaDevicePolicyReport -DeviceId $managedDevice.id -DeviceName $ExpectedDeviceName)
}

if ($null -eq $policyRows) {
    if ($null -eq $deviceConfigurationStates -or $null -eq $deviceConfigurationStates.PSObject.Properties['value'] -or
        $deviceConfigurationStates.value -isnot [array] -or
        $null -ne $deviceConfigurationStates.PSObject.Properties['@odata.nextLink']) {
        throw 'Pilot device configuration-state lookup did not return a complete Graph collection.'
    }
    $stateCount = $deviceConfigurationStates.PSObject.Properties['@odata.count']
    if ($null -ne $stateCount -and (($stateCount.Value -isnot [int] -and $stateCount.Value -isnot [long]) -or
            $stateCount.Value -ne $deviceConfigurationStates.value.Count)) {
        throw 'Pilot device configuration-state lookup returned invalid @odata.count.'
    }
    foreach ($configurationState in $deviceConfigurationStates.value) {
        if ($configurationState -isnot [pscustomobject]) {
            throw 'Pilot device configuration-state lookup returned a malformed row.'
        }
        foreach ($field in 'id', 'displayName', 'state') {
            $property = $configurationState.PSObject.Properties[$field]
            if ($null -eq $property -or $property.Value -isnot [string] -or [string]::IsNullOrWhiteSpace($property.Value)) {
                throw "Pilot device configuration-state row has an invalid '$field'."
            }
        }
        $version = $configurationState.PSObject.Properties['version']
        if ($null -eq $version -or ($version.Value -isnot [int] -and $version.Value -isnot [long]) -or
            $version.Value -lt 0 -or $version.Value -gt [int]::MaxValue) {
            throw "Pilot device configuration-state row has an invalid 'version'."
        }
    }
}

$report = [ordered]@{
    schemaVersion = '1.2'
    collectedAt = [DateTimeOffset]::UtcNow.ToString('o')
    performsMutation = $false
    tenantId = $TenantId
    account = [string] $context.Account
    release = [string] $receipt.release
    pilotGroup = [ordered]@{ id = [string] $receipt.pilotGroup.id; displayName = [string] $receipt.pilotGroup.displayName; memberId = [string] $groupMember.id }
    pilotDevice = [ordered]@{
        entraObjectId = [string] $entraDevice.id
        aadDeviceId = [string] $entraDevice.deviceId
        managedDeviceId = [string] $managedDevice.id
        deviceName = [string] $managedDevice.deviceName
        serialNumber = [string] $managedDevice.serialNumber
        operatingSystem = [string] $managedDevice.operatingSystem
        osVersion = [string] $managedDevice.osVersion
        complianceState = [string] $managedDevice.complianceState
        lastSyncDateTime = ([DateTimeOffset] $managedDevice.lastSyncDateTime).ToString('o')
    }
    profiles = @()
}
if ($null -ne $policyRows) {
    $report.schemaVersion = '1.3'
    $report.pilotDevice.configurationPoliciesReport = [ordered]@{
        source = 'getConfigurationPoliciesReportForDevice'
        rows = $policyRows
    }
} else {
    $report.pilotDevice.configurationStates = @($deviceConfigurationStates.value | Select-Object id, displayName, state, version)
}
foreach ($spec in @($manifest.profiles | Sort-Object order)) {
    $record = @($receipt.profiles | Where-Object id -eq $spec.id)[0]
    $objectId = [string] $record.objectId
    $remote = Invoke-GraphRead -Uri "/v1.0/deviceManagement/deviceConfigurations/${objectId}?`$select=id,displayName,description,lastModifiedDateTime"
    if ([string] $remote.id -cne $objectId -or [string] $remote.displayName -cne [string] $record.displayName) {
        throw "Intune profile '$($spec.id)' no longer matches its receipt identity."
    }
    $assignments = Invoke-GraphRead -Uri "/v1.0/deviceManagement/deviceConfigurations/${objectId}/assignments?`$top=999"
    $groupIds = @($assignments.value | ForEach-Object { $_.target.groupId } | Where-Object { $_ } | Sort-Object -Unique)
    $nextLink = $assignments.PSObject.Properties['@odata.nextLink']
    $exactAssignment = @($assignments.value).Count -eq 1 -and (-not $nextLink -or -not $nextLink.Value) -and
        (Test-ExactPilotAssignment -Assignment $assignments.value[0] -GroupId $receipt.pilotGroup.id)
    $overview = Invoke-GraphRead -Uri "/v1.0/deviceManagement/deviceConfigurations/${objectId}/deviceStatusOverview"
    $statuses = Get-SantaDeviceStatuses -ObjectId $objectId -GraphBaseUri $graphBaseUri
    $report.profiles += [ordered]@{
        id = [string] $spec.id
        required = [bool] $spec.required
        objectId = $objectId
        displayName = [string] $remote.displayName
        description = [string] $remote.description
        lastModifiedDateTime = ([DateTimeOffset] $remote.lastModifiedDateTime).ToString('o')
        assignment = [ordered]@{
            groupIds = $groupIds
            exactPilotOnly = $exactAssignment
        }
        overview = [ordered]@{
            successCount = [int] $overview.successCount
            errorCount = [int] $overview.errorCount
            failedCount = [int] $overview.failedCount
            pendingCount = [int] $overview.pendingCount
            notApplicableCount = [int] $overview.notApplicableCount
        }
        deviceStatuses = @($statuses | ForEach-Object {
            [ordered]@{
                id = [string] $_.id
                deviceDisplayName = [string] $_.deviceDisplayName
                userName = [string] $_.userName
                status = [string] $_.status
                lastReportedDateTime = ([DateTimeOffset] $_.lastReportedDateTime).ToString('o')
            }
        })
    }
}
$report.summary = Test-SantaIntuneProfileReport -State ([pscustomobject] $report) -GroupScoped:$GroupScoped
$json = ([pscustomobject] $report) | ConvertTo-Json -Depth 20
if (-not ($json | Test-Json -SchemaFile (Join-Path $root 'schemas/intune-profile-status.schema.json') -ErrorAction Stop)) {
    throw 'Generated Intune profile status report does not satisfy its schema.'
}
New-Item -ItemType Directory -Path (Split-Path -Parent $OutputPath) -Force | Out-Null
[IO.File]::WriteAllText($OutputPath, ($json + [Environment]::NewLine), [Text.UTF8Encoding]::new($false))
[pscustomobject] $report
