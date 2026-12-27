#Requires -Version 7.6
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [ValidateNotNullOrEmpty()][string] $PackagePath,
    [ValidateNotNullOrEmpty()][string] $PackageVerificationReceiptPath,
    [ValidateNotNullOrEmpty()][string] $ProfileStatusPath = (Join-Path (Split-Path -Parent $PSScriptRoot) '.azure/azd-santa/intune-profile-status.json'),
    [Parameter(Mandatory)][string] $TenantId,
    [Parameter(Mandatory)][string] $PilotGroupId,
    [Parameter(Mandatory)][string] $ExpectedPilotGroupName,
    [Parameter(Mandatory)][string] $ExpectedDeviceName,
    [Parameter(Mandatory)][string] $ExpectedAccount,
    [string] $ReceiptPath = (Join-Path (Split-Path -Parent $PSScriptRoot) '.azure/azd-santa/intune-package-receipt.json'),
    [switch] $StageOnly,
    [switch] $GroupScoped,
    [switch] $VerifyStaged,
    [switch] $UseExistingSession,
    [string] $StagedReceiptPath,
    [switch] $Apply
)

if ($StageOnly -and -not $PSBoundParameters.ContainsKey('ReceiptPath')) {
    $ReceiptPath = Join-Path (Split-Path -Parent $PSScriptRoot) '.azure/azd-santa/intune-package-stage.json'
}

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Santa.Template.psm1') -Force
$lock = Get-SantaLock
$root = Split-Path -Parent $PSScriptRoot
if (-not $PSBoundParameters.ContainsKey('PackagePath')) {
    $PackagePath = Join-Path $root "package/vendor/$($lock.package.assetName)"
}
if (-not $PSBoundParameters.ContainsKey('PackageVerificationReceiptPath')) {
    $PackageVerificationReceiptPath = Join-Path $root "package/verification/santa-$($lock.release.tag).json"
}
$displayName = "Santa $($lock.release.tag) (azd-santa pilot)"
$ownershipMarker = "azd-santa; release=$($lock.release.tag); sha256=$($lock.package.sha256)"
if ($VerifyStaged -and (-not $GroupScoped -or $StageOnly -or -not $Apply)) { throw 'Staged verification requires group-scoped readback.' }
if ($GroupScoped -and -not $StageOnly) {
    if (-not $StagedReceiptPath) { throw 'The app stage receipt is required.' }
    $staged = Get-Content -LiteralPath $StagedReceiptPath -Raw | ConvertFrom-Json
    if ($staged.schemaVersion -cne '1.0' -or $staged.tenantId -ine $TenantId -or $staged.account -ine $ExpectedAccount -or
        $staged.intendedGroup.id -ine $PilotGroupId -or $staged.intendedGroup.displayName -cne $ExpectedPilotGroupName -or
        $staged.intendedGroup.deviceName -cne $ExpectedDeviceName -or $staged.package.sha256 -cne $lock.package.sha256 -or
        $staged.action -cnotin @('staged-unassigned','verified-unassigned') -or $null -ne $staged.assignment -or $staged.package.release -cne $lock.release.tag -or
        $staged.app.id -notmatch '\A[0-9a-fA-F-]{36}\z') { throw 'The app stage receipt does not match the selected pilot.' }
}
if ($StageOnly -or $GroupScoped) {
    $groupKey = ([guid]$PilotGroupId).ToString('D')
    if ($groupKey -eq '00000000-0000-0000-0000-000000000000') { throw 'A nonzero pilot group ID is required.' }
    $displayName += " [$groupKey]"
    $ownershipMarker += "; group=$groupKey"
}

function Invoke-GraphJson {
    param([Parameter(Mandatory)][ValidateSet('GET','POST','PATCH')][string] $Method, [Parameter(Mandatory)][string] $Uri, [object] $Body)
    $parameters = @{ Method = $Method; Uri = $Uri; OutputType = 'PSObject' }
    if ($null -ne $Body) {
        $parameters.Body = ($Body | ConvertTo-Json -Depth 30 -Compress)
        $parameters.ContentType = 'application/json'
    }
    Invoke-MgGraphRequest @parameters
}
function Test-MatchingCanonicalGuid {
    param($Actual, $Expected)
    $parsedId = [guid]::Empty
    return $Actual -is [string] -and $Expected -is [string] -and
        [guid]::TryParseExact($Actual, 'D', [ref] $parsedId) -and $parsedId -ne [guid]::Empty -and
        [string]::Equals($Actual, $parsedId.ToString('D'), [StringComparison]::OrdinalIgnoreCase) -and
        [string]::Equals($Actual, $Expected, [StringComparison]::OrdinalIgnoreCase)
}
function Test-ExactRequiredAssignment {
    param([object] $Assignment, [Parameter(Mandatory)][string] $GroupId)
    return (Test-SantaPilotAssignment -Assignment $Assignment -GroupId $GroupId) -and
        $Assignment.intent -is [string] -and $Assignment.intent.Equals('required', [StringComparison]::OrdinalIgnoreCase)
}
function Write-PackageReceipt {
    param([Parameter(Mandatory)][object] $App, [Parameter(Mandatory)][object] $File, [object] $Assignment, [Parameter(Mandatory)][string] $Action)
    $receipt = [ordered]@{
        schemaVersion = '1.0'
        appliedAt = [DateTimeOffset]::UtcNow.ToString('o')
        tenantId = $TenantId
        account = $context.Account
        action = $Action
        app = [ordered]@{ id = $App.id; displayName = $App.displayName; publishingState = $App.publishingState; committedContentVersion = $App.committedContentVersion; contentFileId = $File.id; uploadState = $File.uploadState }
        package = [ordered]@{ sha256 = [string]$lock.package.sha256; verificationReceipt = $PackageVerificationReceiptPath }
        assignment = if ($Assignment) { [ordered]@{ id = $Assignment.id; intent = $Assignment.intent; groupId = $PilotGroupId; groupDisplayName = $group.displayName; memberId = $members.value[0].id; memberDisplayName = $members.value[0].displayName } }
        intendedGroup = if ($StageOnly) { [ordered]@{ id = $group.id; displayName = $group.displayName; deviceName = $ExpectedDeviceName } }
    }
    if ($StageOnly) { $receipt.package.release = [string]$lock.release.tag }
    else { $receipt.Remove('intendedGroup') }
    New-Item -ItemType Directory -Path (Split-Path -Parent $ReceiptPath) -Force | Out-Null
    [IO.File]::WriteAllText($ReceiptPath, (($receipt | ConvertTo-Json -Depth 20) + [Environment]::NewLine), [Text.UTF8Encoding]::new($false))
    return $receipt
}

function Wait-ContentFileState {
    param([Parameter(Mandatory)][string] $Uri, [Parameter(Mandatory)][string] $Stage)
    for ($attempt = 0; $attempt -lt 12; $attempt++) {
        $file = Invoke-GraphJson -Method GET -Uri $Uri
        if ($file.uploadState -eq "${Stage}Success") { return $file }
        if ($file.uploadState -notin @("${Stage}Pending", 'success')) { throw "Intune content stage '$Stage' failed: $($file.uploadState)" }
        Start-Sleep -Seconds ([Math]::Min(30, [Math]::Pow(2, $attempt)))
    }
    throw "Timed out waiting for Intune content stage '$Stage'."
}

function Protect-IntuneContent {
    param([Parameter(Mandatory)][string] $Path)
    # Hash and encrypt the same snapshot, even if the file changed since preflight.
    $source = [IO.File]::ReadAllBytes($Path)
    $digest = [Security.Cryptography.SHA256]::HashData($source)
    if ($source.Length -ne $lock.package.size -or [Convert]::ToHexString($digest) -ne $lock.package.sha256) {
        throw 'Package bytes no longer match the release lock.'
    }
    $target = $crypto = $encryptor = $aes = $hmac = $keyGenerator = $null
    try {
        $aes = [Security.Cryptography.Aes]::Create()
        $initializationVector = $aes.IV
        $keyGenerator = [Security.Cryptography.AesCryptoServiceProvider]::new()
        $keyGenerator.GenerateKey()
        $macKey = $keyGenerator.Key
        $hmac = [Security.Cryptography.HMACSHA256]::new($macKey)
        $hmacLength = $hmac.HashSize / 8
        $keyGenerator.GenerateKey()
        $encryptionKey = $keyGenerator.Key
        $target = [IO.MemoryStream]::new()
        $target.Write([byte[]]::new($hmacLength + $initializationVector.Length), 0, $hmacLength + $initializationVector.Length)
        $encryptor = $aes.CreateEncryptor($encryptionKey, $initializationVector)
        $crypto = [Security.Cryptography.CryptoStream]::new($target, $encryptor, [Security.Cryptography.CryptoStreamMode]::Write, $true)
        $crypto.Write($source, 0, $source.Length)
        $crypto.FlushFinalBlock()
        $target.Position = $hmacLength
        $target.Write($initializationVector, 0, $initializationVector.Length)
        $target.Position = $hmacLength
        $mac = $hmac.ComputeHash($target)
        $target.Position = 0
        $target.Write($mac, 0, $mac.Length)
        [pscustomobject]@{
            Bytes = $target.ToArray()
            Info = [ordered]@{
                '@odata.type' = 'microsoft.graph.fileEncryptionInfo'
                encryptionKey = [Convert]::ToBase64String($encryptionKey)
                initializationVector = [Convert]::ToBase64String($initializationVector)
                mac = [Convert]::ToBase64String($mac)
                macKey = [Convert]::ToBase64String($macKey)
                profileIdentifier = 'ProfileVersion1'
                fileDigest = [Convert]::ToBase64String($digest)
                fileDigestAlgorithm = 'SHA256'
            }
        }
    }
    finally {
        if ($crypto) { $crypto.Dispose() }
        if ($encryptor) { $encryptor.Dispose() }
        if ($target) { $target.Dispose() }
        if ($hmac) { $hmac.Dispose() }
        if ($keyGenerator) { $keyGenerator.Dispose() }
        if ($aes) { $aes.Dispose() }
    }
}

function Send-BlockBlob {
    param([Parameter(Mandatory)][string] $SasUri, [Parameter(Mandatory)][byte[]] $Bytes)
    $blockSize = 4MB
    $blockIds = [Collections.Generic.List[string]]::new()
    for ($offset = 0; $offset -lt $Bytes.Length; $offset += $blockSize) {
        $length = [Math]::Min($blockSize, $Bytes.Length - $offset)
        $block = [byte[]]::new($length)
        [Array]::Copy($Bytes, $offset, $block, 0, $length)
        $blockId = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(('{0:d6}' -f ($offset / $blockSize))))
        $blockIds.Add($blockId)
        Invoke-WebRequest -Method PUT -Uri "$SasUri&comp=block&blockid=$([Uri]::EscapeDataString($blockId))" -Headers @{ 'x-ms-blob-type' = 'BlockBlob' } -Body $block -ContentType 'application/octet-stream' | Out-Null
        Write-Progress -Activity 'Uploading Santa package to Intune storage' -PercentComplete ((($offset + $length) / $Bytes.Length) * 100)
    }
    $xml = '<?xml version="1.0" encoding="utf-8"?><BlockList>' + (($blockIds | ForEach-Object { "<Latest>$_</Latest>" }) -join '') + '</BlockList>'
    Invoke-WebRequest -Method PUT -Uri "$SasUri&comp=blocklist" -Body $xml -ContentType 'application/xml' | Out-Null
    Write-Progress -Activity 'Uploading Santa package to Intune storage' -Completed
}

$PackagePath = (Resolve-Path -LiteralPath $PackagePath).ProviderPath
Test-SantaPackageVerificationReceipt -Path $PackageVerificationReceiptPath -PackagePath $PackagePath | Out-Null
if (-not ($StageOnly -or $VerifyStaged)) {
    $profileStatusRaw = Get-Content -LiteralPath $ProfileStatusPath -Raw
    if (-not ($profileStatusRaw | Test-Json -SchemaFile (Join-Path (Split-Path -Parent $PSScriptRoot) 'schemas/intune-profile-status.schema.json') -ErrorAction Stop)) {
        throw 'Intune profile status report does not satisfy its schema.'
    }
    $profileStatus = $profileStatusRaw | ConvertFrom-Json
    $statusAge = [DateTimeOffset]::UtcNow - [DateTimeOffset]$profileStatus.collectedAt
    if ($statusAge.TotalMinutes -lt -5 -or $statusAge.TotalMinutes -gt 30) { throw 'Intune profile status report must have been collected within the last 30 minutes.' }
    if ($profileStatus.tenantId -ne $TenantId -or $profileStatus.account -ne $ExpectedAccount -or
        $profileStatus.pilotGroup.id -ne $PilotGroupId -or $profileStatus.pilotGroup.displayName -ne $ExpectedPilotGroupName -or
        $profileStatus.pilotDevice.deviceName -ne $ExpectedDeviceName) {
        throw 'Intune profile status report does not match the selected tenant, account, group, and device.'
    }
    $verifiedProfileStatus = Test-SantaIntuneProfileReport -State $profileStatus -GroupScoped:$GroupScoped
    if (-not $profileStatus.summary.deliveryReadiness -or -not $verifiedProfileStatus.deliveryReadiness) { throw 'Exact-device prerequisite profile readiness is not proven.' }
}

if (-not $Apply) {
    if ($StageOnly) {
        Write-Information "WHAT-IF: would stage '$displayName' without assigning it." -InformationAction Continue
        return
    }
    Write-Information "WHAT-IF: would upload '$displayName' and assign it as Required only to '$ExpectedPilotGroupName' ($PilotGroupId)." -InformationAction Continue
    return
}
$operation = if ($StageOnly) { "Stage unassigned $displayName" } else { "Upload and require $displayName" }
if (-not $VerifyStaged -and -not $PSCmdlet.ShouldProcess("Intune tenant $TenantId, group $PilotGroupId", $operation)) { return }

if ($UseExistingSession) {
    $session = Get-MgContext -ErrorAction Stop
    $requiredScopes = @('DeviceManagementApps.ReadWrite.All','Group.Read.All')
    if (-not ($StageOnly -or $VerifyStaged)) { $requiredScopes += @('DeviceManagementManagedDevices.Read.All','Device.Read.All') }
    if (-not $session -or $session.Environment -cne 'Global' -or
        [string]$session.AuthType -cnotin @('Delegated','UserProvidedAccessToken') -or
        @($requiredScopes | Where-Object { $_ -notin $session.Scopes }).Count -gt 0) {
        throw 'The existing Graph session is not a compatible Global session with the required delegated scopes.'
    }
} elseif ($StageOnly -or $VerifyStaged) {
    Connect-MgGraph -TenantId $TenantId -Scopes @('DeviceManagementApps.ReadWrite.All','Group.Read.All') -ContextScope Process -NoWelcome
} else {
    Connect-MgGraph -TenantId $TenantId -Scopes @('DeviceManagementApps.ReadWrite.All','Group.Read.All','DeviceManagementManagedDevices.Read.All','Device.Read.All') -ContextScope Process -NoWelcome
}
$context = Get-MgContext
if ($context.TenantId -ne $TenantId -or $context.Account -ne $ExpectedAccount) { throw "Authenticated context does not match the authorized tenant/account: $($context.Account) / $($context.TenantId)" }

$group = Invoke-GraphJson -Method GET -Uri "https://graph.microsoft.com/v1.0/groups/${PilotGroupId}?`$select=id,displayName,securityEnabled,mailEnabled,groupTypes,membershipRule"
if (($StageOnly -or $GroupScoped) -and ($group.id -ine $PilotGroupId -or $group.securityEnabled -ne $true -or $group.mailEnabled -ne $false -or $group.groupTypes -isnot [array] -or $group.groupTypes.Count -ne 0)) {
    throw 'The selected pilot group is not the exact static security group.'
}
if ($group.displayName -ne $ExpectedPilotGroupName) { throw "Pilot group display name mismatch: $($group.displayName)" }
if (-not $group.securityEnabled -or $group.mailEnabled -or 'DynamicMembership' -in @($group.groupTypes) -or $group.membershipRule) { throw 'Pilot group must be a static security group.' }
function Get-VerifiedPilotMember {
    $members = Invoke-GraphJson -Method GET -Uri "https://graph.microsoft.com/v1.0/groups/$PilotGroupId/members?`$select=id,displayName,deviceId,operatingSystem"
    if ($null -ne $members.PSObject.Properties['@odata.nextLink']) { throw 'Pilot group membership is incomplete: Graph returned @odata.nextLink.' }
    if (@($members.value).Count -ne 1 -or $members.value[0].'@odata.type' -ne '#microsoft.graph.device' -or $members.value[0].displayName -ne $ExpectedDeviceName -or $members.value[0].operatingSystem -notin @('macOS', 'MacMDM')) { throw 'Pilot group is not the exact one-device macOS target.' }

    $pilotMember = $members.value[0]
    $expectedIdentity = @{
        id = $profileStatus.pilotGroup.memberId
        deviceId = $profileStatus.pilotDevice.aadDeviceId
    }
    foreach ($field in $expectedIdentity.Keys) {
        if (-not (Test-MatchingCanonicalGuid -Actual $pilotMember.$field -Expected $expectedIdentity[$field])) {
            throw 'Pilot device identity does not match the validated profile status report.'
        }
    }

    return $members
}

if (-not ($StageOnly -or $VerifyStaged)) {
    $members = Get-VerifiedPilotMember
    $pilotMember = $members.value[0]
    $registrationId = $pilotMember.deviceId.ToLowerInvariant()
    $managedDevices = Invoke-GraphJson -Method GET -Uri "https://graph.microsoft.com/beta/deviceManagement/managedDevices?`$filter=azureADDeviceId eq '$registrationId'&`$select=id,azureADDeviceId,deviceName,operatingSystem,serialNumber,managementState&`$top=2"
    if ($managedDevices -isnot [pscustomobject] -or $null -ne $managedDevices.PSObject.Properties['@odata.nextLink'] -or
        $managedDevices.value -isnot [array] -or $managedDevices.value.Count -ne 1) {
        throw 'Pilot managed-device lookup is incomplete or did not return exactly one record.'
    }

    $count = $managedDevices.PSObject.Properties['@odata.count']
    if ($null -ne $count -and (($count.Value -isnot [int] -and $count.Value -isnot [long]) -or $count.Value -ne 1)) {
        throw 'Pilot managed-device lookup returned invalid @odata.count.'
    }

    $managedDevice = $managedDevices.value[0]
    if ($managedDevice -isnot [pscustomobject] -or
        -not (Test-MatchingCanonicalGuid -Actual $managedDevice.id -Expected $profileStatus.pilotDevice.managedDeviceId) -or
        -not (Test-MatchingCanonicalGuid -Actual $managedDevice.azureADDeviceId -Expected $registrationId) -or
        $managedDevice.deviceName -isnot [string] -or
        -not [string]::Equals($managedDevice.deviceName, $ExpectedDeviceName, [StringComparison]::Ordinal) -or
        $managedDevice.operatingSystem -isnot [string] -or
        -not [string]::Equals($managedDevice.operatingSystem, 'macOS', [StringComparison]::OrdinalIgnoreCase) -or
        $managedDevice.serialNumber -isnot [string] -or [string]::IsNullOrWhiteSpace($managedDevice.serialNumber) -or
        -not [string]::Equals($managedDevice.serialNumber, $profileStatus.pilotDevice.serialNumber, [StringComparison]::Ordinal)) {
        throw 'Current Intune enrollment does not match the validated profile status report and exact pilot target.'
    }

    $deviceType = $managedDevice.PSObject.Properties['@odata.type']
    if ($null -ne $deviceType -and ($deviceType.Value -isnot [string] -or
        -not [string]::Equals($deviceType.Value, '#microsoft.graph.managedDevice', [StringComparison]::Ordinal))) {
        throw 'Pilot managed-device record returned invalid @odata.type.'
    }
    if ($managedDevice.managementState -isnot [string] -or
        -not [string]::Equals($managedDevice.managementState, 'managed', [StringComparison]::Ordinal)) {
        throw "Current Intune enrollment must have managementState 'managed'."
    }
}

$escapedName = $displayName.Replace("'", "''")
$existing = Invoke-GraphJson -Method GET -Uri "https://graph.microsoft.com/beta/deviceAppManagement/mobileApps?`$filter=displayName eq '$escapedName'"

$appBody = [ordered]@{
    '@odata.type' = '#microsoft.graph.macOSPkgApp'
    displayName = $displayName
    description = 'Santa endpoint security in MONITOR mode. Owned by the azd-santa one-device pilot.'
    publisher = 'North Pole Security, Inc.'
    fileName = $lock.package.assetName
    primaryBundleId = [string]$lock.package.bundleIdentifier
    primaryBundleVersion = [string]$lock.package.bundleShortVersion
    includedApps = @([ordered]@{ '@odata.type' = 'microsoft.graph.macOSIncludedApp'; bundleId = [string]$lock.package.bundleIdentifier; bundleVersion = [string]$lock.package.bundleShortVersion })
    ignoreVersionDetection = $false
    minimumSupportedOperatingSystem = [ordered]@{ '@odata.type' = 'microsoft.graph.macOSMinimumOperatingSystem'; v14_0 = $true }
    informationUrl = [string]$lock.release.releaseUrl
    developer = 'North Pole Security, Inc.'
    owner = 'azd-santa'
    notes = $ownershipMarker
    isFeatured = $false
    roleScopeTagIds = @('0')
}
if ($StageOnly -or $GroupScoped) { Assert-SantaAssignmentCollection -Response $existing }
$existingApps = @($existing.value)
$file = $null
$assignmentAction = 'uploaded'
$app = $null
if ($GroupScoped -and -not $StageOnly -and $existingApps.Count -eq 0) {
    # Intune can omit a published macOS PKG from a display-name query.
    # The stage receipt pins its ID and the checks below verify its content and ownership.
    $app = Invoke-GraphJson -Method GET -Uri "https://graph.microsoft.com/beta/deviceAppManagement/mobileApps/$($staged.app.id)"
    if ($app.id -ine $staged.app.id) { throw 'The exact staged Intune app is missing or has been replaced.' }
    $existingApps = @($app)
}
if ($GroupScoped -and -not $StageOnly -and
    ($existingApps.Count -ne 1 -or $existingApps[0].id -ine $staged.app.id)) {
    throw 'The exact staged Intune app is missing or has been replaced.'
}
if ($existingApps.Count -gt 1) {
    throw "An app named '$displayName' already exists and is not an uncommitted template-owned object; refusing to overwrite or duplicate it."
}
if ($existingApps.Count -eq 1) {
    if (-not $app) {
        $app = Invoke-GraphJson -Method GET -Uri "https://graph.microsoft.com/beta/deviceAppManagement/mobileApps/$($existingApps[0].id)"
    }
    if ($app.'@odata.type' -ne '#microsoft.graph.macOSPkgApp' -or $app.displayName -ne $displayName -or
        $app.notes -ne $ownershipMarker -or $app.owner -ne 'azd-santa' -or
        $app.primaryBundleId -ne $lock.package.bundleIdentifier -or $app.primaryBundleVersion -ne $lock.package.bundleShortVersion) {
        throw "Existing app '$($app.id)' does not match the locked template-owned package."
    }
    $readback = Invoke-GraphJson -Method GET -Uri "https://graph.microsoft.com/beta/deviceAppManagement/mobileApps/$($app.id)/assignments"
    Assert-SantaAssignmentCollection -Response $readback
    if ($app.committedContentVersion) {
        $alreadyAssigned = $readback.value.Count -eq 1 -and (Test-ExactRequiredAssignment -Assignment $readback.value[0] -GroupId $PilotGroupId)
        $unassigned = $readback.value.Count -eq 0 -and -not $app.isAssigned
        if ($app.publishingState -ne 'published' -or ($StageOnly -and -not $unassigned) -or
            (-not $StageOnly -and -not $alreadyAssigned -and -not ($GroupScoped -and $unassigned))) {
            throw "Published app '$($app.id)' is not in the exact required pilot state."
        }
        $contentFiles = Invoke-GraphJson -Method GET -Uri "https://graph.microsoft.com/beta/deviceAppManagement/mobileApps/$($app.id)/microsoft.graph.macOSPkgApp/contentVersions/$($app.committedContentVersion)/files"
        if ($StageOnly -or $GroupScoped) { Assert-SantaAssignmentCollection -Response $contentFiles }
        if (@($contentFiles.value).Count -ne 1 -or $contentFiles.value[0].name -ne $lock.package.assetName -or
            [long]$contentFiles.value[0].size -ne [long]$lock.package.size -or $contentFiles.value[0].uploadState -ne 'commitFileSuccess') {
            throw "Published app '$($app.id)' does not have the expected committed package file."
        }
        $file = $contentFiles.value[0]
        if ($GroupScoped -and -not $StageOnly -and
            ($app.id -ine $staged.app.id -or $file.id -cne $staged.app.contentFileId -or
                [string]$app.committedContentVersion -cne [string]$staged.app.committedContentVersion)) {
            throw 'The app or committed package file no longer matches the stage receipt.'
        }
        if ($VerifyStaged) { return }
        if ($StageOnly -or $alreadyAssigned) {
            $action = if ($StageOnly) { 'verified-unassigned' } else { 'verified-existing' }
            Write-PackageReceipt -App $app -File $file -Assignment ($readback.value | Select-Object -First 1) -Action $action | ConvertTo-Json -Depth 20
            return
        }
        $assignmentAction = 'assigned-staged'
    }
    if (-not $file -and ($readback.value.Count -ne 0 -or $app.isAssigned)) { throw "Uncommitted app '$($app.id)' already has assignments." }
}
if (-not $file) {
    if ($GroupScoped -and -not $StageOnly) { throw 'The staged application no longer has committed content. Reconcile it before deployment.' }
    $protected = Protect-IntuneContent -Path $PackagePath
    if ($existingApps.Count -eq 0) {
        $app = Invoke-GraphJson -Method POST -Uri 'https://graph.microsoft.com/beta/deviceAppManagement/mobileApps' -Body $appBody
    }
    $base = "https://graph.microsoft.com/beta/deviceAppManagement/mobileApps/$($app.id)/microsoft.graph.macOSPkgApp/contentVersions"
    $existingContent = Invoke-GraphJson -Method GET -Uri $base
    if ($StageOnly -or $GroupScoped) { Assert-SantaAssignmentCollection -Response $existingContent }
    if (@($existingContent.value).Count -eq 0) {
        $content = Invoke-GraphJson -Method POST -Uri $base -Body @{ '@odata.type' = '#microsoft.graph.mobileAppContent' }
    }
    elseif (@($existingContent.value).Count -eq 1) {
        $content = $existingContent.value[0]
        $existingFiles = Invoke-GraphJson -Method GET -Uri "$base/$($content.id)/files"
        if ($StageOnly -or $GroupScoped) { Assert-SantaAssignmentCollection -Response $existingFiles }
        if (@($existingFiles.value).Count -ne 0) { throw "The uncommitted template-owned app '$($app.id)' already has a content file; refusing an ambiguous retry." }
    }
    else {
        throw 'The uncommitted template-owned app has multiple content versions; refusing an ambiguous retry.'
    }
    $fileBody = [ordered]@{
        '@odata.type' = '#microsoft.graph.mobileAppContentFile'
        name = $lock.package.assetName
        size = $lock.package.size
        sizeEncrypted = $protected.Bytes.Length
        isFrameworkFile = $false
        isDependency = $false
    }
    $file = Invoke-GraphJson -Method POST -Uri "$base/$($content.id)/files" -Body $fileBody
    $fileUri = "$base/$($content.id)/files/$($file.id)"
    $file = Wait-ContentFileState -Uri $fileUri -Stage 'azureStorageUriRequest'
    Send-BlockBlob -SasUri $file.azureStorageUri -Bytes $protected.Bytes
    Invoke-GraphJson -Method POST -Uri "$fileUri/commit" -Body @{ fileEncryptionInfo = $protected.Info } | Out-Null
    $file = Wait-ContentFileState -Uri $fileUri -Stage 'commitFile'
    Invoke-GraphJson -Method PATCH -Uri "https://graph.microsoft.com/beta/deviceAppManagement/mobileApps/$($app.id)" -Body @{ '@odata.type' = '#microsoft.graph.macOSPkgApp'; committedContentVersion = [string]$content.id } | Out-Null

    for ($attempt = 0; $attempt -lt 18; $attempt++) {
        $app = Invoke-GraphJson -Method GET -Uri "https://graph.microsoft.com/beta/deviceAppManagement/mobileApps/$($app.id)"
        if ($app.publishingState -eq 'published') { break }
        if ($app.publishingState -eq 'notPublished' -and $attempt -gt 2) { throw 'Intune did not publish the committed app.' }
        Start-Sleep -Seconds 10
    }
    if ($app.publishingState -ne 'published') { throw 'Timed out waiting for Intune to publish the app.' }
}

if ($StageOnly -or $GroupScoped) {
    if (-not $StageOnly) {
        $freshGroup = Invoke-GraphJson -Method GET -Uri "https://graph.microsoft.com/v1.0/groups/${PilotGroupId}?`$select=id,displayName,securityEnabled,mailEnabled,groupTypes,membershipRule"
        if ($freshGroup.id -ine $PilotGroupId -or $freshGroup.displayName -cne $ExpectedPilotGroupName -or
            $freshGroup.securityEnabled -ne $true -or $freshGroup.mailEnabled -ne $false -or
            $freshGroup.groupTypes -isnot [array] -or $freshGroup.groupTypes.Count -ne 0 -or $freshGroup.membershipRule) {
            throw 'Pilot group changed before assignment.'
        }
        $null = Get-VerifiedPilotMember
    }
    $readback = Invoke-GraphJson -Method GET -Uri "https://graph.microsoft.com/beta/deviceAppManagement/mobileApps/$($app.id)/assignments"
    Assert-SantaAssignmentCollection -Response $readback
    if ($readback.value.Count -ne 0 -or $app.isAssigned) { throw 'Staged app has an unexpected assignment.' }
    if ($StageOnly) {
        Write-PackageReceipt -App $app -File $file -Action 'staged-unassigned' | ConvertTo-Json -Depth 20
        return
    }
}

$assignment = Invoke-GraphJson -Method POST -Uri "https://graph.microsoft.com/beta/deviceAppManagement/mobileApps/$($app.id)/assignments" -Body ([ordered]@{
    '@odata.type' = '#microsoft.graph.mobileAppAssignment'
    intent = 'required'
    target = [ordered]@{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = $PilotGroupId }
})
$readback = Invoke-GraphJson -Method GET -Uri "https://graph.microsoft.com/beta/deviceAppManagement/mobileApps/$($app.id)/assignments"
Assert-SantaAssignmentCollection -Response $readback
if ($readback.value.Count -ne 1 -or -not (Test-ExactRequiredAssignment -Assignment $readback.value[0] -GroupId $PilotGroupId)) { throw 'Assignment read-back did not match the exact required pilot target.' }
Write-PackageReceipt -App $app -File $file -Assignment $readback.value[0] -Action $assignmentAction | ConvertTo-Json -Depth 20
