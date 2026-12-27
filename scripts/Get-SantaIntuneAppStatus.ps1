#Requires -Version 7.6
[CmdletBinding()]
param(
    [Parameter(Mandatory)][guid] $TenantId,
    [Parameter(Mandatory)][ValidatePattern('\A[^@\s]+@[^@\s]+\z')][string] $ExpectedAccount,
    [ValidatePattern('\A[A-Za-z0-9][A-Za-z0-9_-]{0,63}\z')][string] $EnvironmentName = 'azd-santa'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $PSScriptRoot 'Santa.Template.psm1')

function Read-CanonicalId($Value) {
    $parsed = [guid]::Empty
    if ($Value -isnot [string] -or -not [guid]::TryParseExact($Value, 'D', [ref]$parsed) -or
        $parsed -eq [guid]::Empty -or $Value -ine $parsed.ToString('D')) {
        throw 'The selected pilot contains an invalid identifier.'
    }
    return $parsed.ToString('D')
}

function Read-Graph([string] $Path) {
    Invoke-MgGraphRequest -Method GET -Uri ('https://graph.microsoft.com/' + $Path) -OutputType PSObject
}

$prefix = if ($PSBoundParameters.ContainsKey('EnvironmentName')) { 'santa-' } else { '' }
$receiptDirectory = Join-Path $root ".azure/$EnvironmentName"
$receipt = Get-Content -Raw -LiteralPath (Join-Path $receiptDirectory "${prefix}intune-package-receipt.json") | ConvertFrom-Json -DateKind String
$profileJson = Get-Content -Raw -LiteralPath (Join-Path $receiptDirectory "${prefix}intune-profile-status.json")
if (-not (Test-Json -Json $profileJson -SchemaFile (Join-Path $root 'schemas/intune-profile-status.schema.json'))) {
    throw 'The saved profile status does not satisfy its schema.'
}
$profile = $profileJson | ConvertFrom-Json -DateKind String
$lock = Get-SantaLock
$groupId = Read-CanonicalId $profile.pilotGroup.id
$registrationId = Read-CanonicalId $profile.pilotDevice.aadDeviceId
$deviceObjectId = Read-CanonicalId $profile.pilotDevice.entraObjectId
$managedId = Read-CanonicalId $profile.pilotDevice.managedDeviceId
$appId = Read-CanonicalId $receipt.app.id
$deviceName = $profile.pilotDevice.deviceName
if ($TenantId -eq [guid]::Empty -or (Read-CanonicalId $receipt.tenantId) -ne $TenantId.ToString('D') -or
    (Read-CanonicalId $profile.tenantId) -ne $TenantId.ToString('D') -or
    $receipt.account -ine $ExpectedAccount -or $profile.account -ine $ExpectedAccount -or
    $profile.release -cne $lock.release.tag -or $receipt.package.sha256 -cne $lock.package.sha256 -or
    (Read-CanonicalId $receipt.assignment.groupId) -ne $groupId -or
    $receipt.assignment.groupDisplayName -cne $profile.pilotGroup.displayName -or
    (Read-CanonicalId $receipt.assignment.memberId) -ne $deviceObjectId -or
    (Read-CanonicalId $profile.pilotGroup.memberId) -ne $deviceObjectId -or
    $receipt.assignment.intent -cne 'required' -or $receipt.assignment.memberDisplayName -cne $deviceName -or
    [string]::IsNullOrWhiteSpace($profile.pilotDevice.serialNumber)) {
    throw 'The package assignment and profile report do not bind the same pilot device and release.'
}

$appName = "Santa $($lock.release.tag) (azd-santa pilot)"
$owner = "azd-santa; release=$($lock.release.tag); sha256=$($lock.package.sha256)"
if ($receipt.app.displayName -ceq "$appName [$groupId]") {
    $appName += " [$groupId]"
    $owner += "; group=$groupId"
}
if ($receipt.app.displayName -cne $appName) { throw 'The saved app is not the selected Santa package.' }
$requiredScopes = @('DeviceManagementManagedDevices.Read.All','Group.Read.All','Device.Read.All')
$context = Get-MgContext -ErrorAction Stop
if (-not $context -or $context.Environment -cne 'Global' -or
    [string]$context.AuthType -cnotin @('Delegated','UserProvidedAccessToken') -or
    $context.TenantId -ine $TenantId.ToString('D') -or $context.Account -ine $ExpectedAccount -or
    ('DeviceManagementApps.Read.All' -notin $context.Scopes -and 'DeviceManagementApps.ReadWrite.All' -notin $context.Scopes) -or
    @($requiredScopes | Where-Object { $_ -notin $context.Scopes }).Count -gt 0) {
    throw 'Use an approved Graph session with the selected tenant, account and read scopes.'
}

$group = Read-Graph ('v1.0/groups/' + $groupId + '?$select=id,displayName,securityEnabled,mailEnabled,groupTypes,membershipRule')
if ((Read-CanonicalId $group.id) -ne $groupId -or $group.displayName -cne $profile.pilotGroup.displayName -or
    $group.securityEnabled -isnot [bool] -or $group.mailEnabled -isnot [bool] -or
    $group.securityEnabled -ne $true -or $group.mailEnabled -ne $false -or
    $group.groupTypes -isnot [array] -or $group.groupTypes.Count -ne 0 -or $group.membershipRule) {
    throw 'The pilot group no longer matches the saved static group.'
}
$members = Read-Graph ('v1.0/groups/' + $groupId + '/members?$select=id,deviceId,displayName,operatingSystem&$top=2')
Assert-SantaAssignmentCollection -Response $members
if ($members.value.Count -ne 1 -or $members.value[0].'@odata.type' -cne '#microsoft.graph.device' -or
    (Read-CanonicalId $members.value[0].id) -ne $deviceObjectId -or
    (Read-CanonicalId $members.value[0].deviceId) -ne $registrationId -or
    $members.value[0].displayName -cne $deviceName -or $members.value[0].operatingSystem -notin @('macOS','MacMDM')) {
    throw 'The pilot group does not contain exactly the recorded Mac.'
}
$managed = Read-Graph ('v1.0/deviceManagement/managedDevices/' + $managedId + '?$select=id,deviceName,operatingSystem,serialNumber,azureADDeviceId,managementState')
if ((Read-CanonicalId $managed.id) -ne $managedId -or (Read-CanonicalId $managed.azureADDeviceId) -ne $registrationId -or
    $managed.deviceName -cne $deviceName -or $managed.operatingSystem -ine 'macOS' -or
    $managed.serialNumber -cne $profile.pilotDevice.serialNumber -or $managed.managementState -cne 'managed') {
    throw 'The recorded enrollment is no longer the exact managed pilot Mac.'
}
$appPath = 'beta/deviceAppManagement/mobileApps/' + $appId
$app = Read-Graph $appPath
if ((Read-CanonicalId $app.id) -ne $appId -or $app.'@odata.type' -cne '#microsoft.graph.macOSPkgApp' -or
    $app.displayName -cne $appName -or $app.owner -cne 'azd-santa' -or $app.notes -cne $owner -or
    $app.primaryBundleId -cne $lock.package.bundleIdentifier -or $app.primaryBundleVersion -cne $lock.package.bundleShortVersion -or
    $app.publishingState -cne 'published' -or [string]::IsNullOrWhiteSpace($receipt.app.committedContentVersion) -or
    [string]$app.committedContentVersion -cne [string]$receipt.app.committedContentVersion) {
    throw 'The published app no longer matches the locked package and assignment receipt.'
}
$assignments = Read-Graph ($appPath + '/assignments')
Assert-SantaAssignmentCollection -Response $assignments
if ($assignments.value.Count -ne 1 -or $assignments.value[0].intent -cne 'required' -or
    [string]::IsNullOrWhiteSpace($receipt.assignment.id) -or $assignments.value[0].id -cne $receipt.assignment.id -or
    -not (Test-SantaPilotAssignment -Assignment $assignments.value[0] -GroupId $groupId)) {
    throw 'The app is not assigned exclusively as required to the recorded pilot group.'
}

# This POST is an inline report read. It creates neither an export job nor a deployment.
$columns = @('ApplicationId','DeviceId','DeviceName','InstallState','AppVersion','LastModifiedDateTime')
$body = @{ filter = "(ApplicationId eq '$appId')"; select = $columns; top = 20; skip = 0 } | ConvertTo-Json -Compress
$response = Invoke-MgGraphRequest -Method POST -Uri 'https://graph.microsoft.com/v1.0/deviceManagement/reports/microsoft.graph.retrieveDeviceAppInstallationStatusReport' -Body $body -ContentType 'application/json' -OutputType HttpResponseMessage
try {
    $length = $response.Content.Headers.ContentLength
    if ($length -gt 1MB) { throw 'The app report exceeded the response limit.' }
    $stream = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
    try {
        $buffer = [byte[]]::new(1MB + 1)
        $count = 0
        while ($count -lt $buffer.Length) {
            $read = $stream.ReadAsync($buffer, $count, $buffer.Length - $count).GetAwaiter().GetResult()
            if ($read -eq 0) { break }
            $count += $read
        }
        if ($count -gt 1MB) { throw 'The app report exceeded the response limit.' }
        $content = [Text.UTF8Encoding]::new($false, $true).GetString($buffer, 0, $count)
    } finally { $stream.Dispose() }
    $report = ConvertFrom-Json -InputObject $content -AsHashtable -DateKind String
} finally { $response.Dispose() }

$keys = @($report.Schema | ForEach-Object { $_.Column })
if ($report -isnot [System.Collections.IDictionary] -or $report.Contains('@odata.nextLink') -or
    ($report.TotalRowCount -isnot [int] -and $report.TotalRowCount -isnot [long]) -or
    $report.TotalRowCount -gt 20 -or $report['Values'] -isnot [array] -or $report.TotalRowCount -ne $report['Values'].Count -or
    $keys.Count -ne $columns.Count -or @($columns | Where-Object { $_ -cnotin $keys }).Count -ne 0) {
    throw 'Intune returned an incomplete or unrecognized app report.'
}
$matched = @(
    foreach ($cells in $report['Values']) {
        if ($cells -isnot [array] -or $cells.Count -ne $keys.Count) { throw 'Intune returned an invalid app report row.' }
        $row = @{}
        for ($i = 0; $i -lt $keys.Count; $i++) { $row[$keys[$i]] = $cells[$i] }
        if ((Read-CanonicalId $row.ApplicationId) -ne $appId) { throw 'Intune returned a row for a different application.' }
        if ((Read-CanonicalId $row.DeviceId) -eq $managedId) {
            if ($row.DeviceName -cne $deviceName) { throw 'The app report has a conflicting device name.' }
            $row
        }
    }
)
if ($matched.Count -gt 1) { throw 'Intune returned multiple rows for the recorded device.' }
$now = [DateTimeOffset]::UtcNow
$observation = if ($matched.Count -eq 1) {
    $row = $matched[0]
    if (($row.InstallState -isnot [int] -and $row.InstallState -isnot [long]) -or
        $row.AppVersion -isnot [string] -or $row.AppVersion -cnotmatch '\A[0-9A-Za-z.+_-]{0,64}\z' -or
        $row.LastModifiedDateTime -isnot [string] -or $row.LastModifiedDateTime -cnotmatch '\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?(?:Z|[+-]\d{2}:\d{2})?\z') {
        throw 'Intune returned an unrecognized status, version, or timestamp.'
    }
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $dateStyle = [Globalization.DateTimeStyles]::AssumeUniversal
    $providerTime = [DateTimeOffset]::MinValue
    # Parse the calendar date even for zone-less values. Only compare instants
    # when the provider supplied an explicit offset.
    if (-not [DateTimeOffset]::TryParse($row.LastModifiedDateTime, $culture, $dateStyle, [ref]$providerTime)) {
        throw 'Intune returned an invalid provider calendar timestamp.'
    }
    $receiptTime = [DateTimeOffset]::MinValue
    $hasAssignmentReceiptTime = $receipt.action -cin @('uploaded','assigned-staged') -and
        $receipt.appliedAt -is [string] -and $receipt.appliedAt -cmatch '(?:Z|[+-]\d{2}:\d{2})$' -and
        [DateTimeOffset]::TryParse($receipt.appliedAt, $culture, $dateStyle, [ref]$receiptTime) -and $receiptTime -le $now
    $freshness = if ($row.LastModifiedDateTime -cnotmatch '(?:Z|[+-]\d{2}:\d{2})$') { 'unknown-no-offset' }
        elseif ($providerTime -gt $now) { 'future' }
        elseif ($providerTime -lt $now.AddHours(-24)) { 'stale' }
        elseif (-not $hasAssignmentReceiptTime -or $providerTime -lt $receiptTime) { 'unknown-assignment-timing' }
        else { 'recent-after-assignment-receipt' }
    [ordered]@{ installState = $row.InstallState; version = $row.AppVersion
        providerTimestamp = $row.LastModifiedDateTime; freshness = $freshness }
}
[pscustomobject]@{
    state = if ($observation) { 'reported' } else { 'awaiting-report' }
    environment = $EnvironmentName
    deviceName = $deviceName
    release = $lock.release.tag
    observedAtUtc = $now.ToString('o')
    observation = $observation
}
