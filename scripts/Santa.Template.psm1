#Requires -Version 7.6
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-RepositoryRoot {
    return (Split-Path -Parent $PSScriptRoot)
}

function Get-SantaLock {
    $path = Join-Path (Get-RepositoryRoot) 'package/santa.lock.json'
    return Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
}

function Get-ProfileManifest {
    $path = Join-Path (Get-RepositoryRoot) 'profiles/manifests/baseline.json'
    return Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
}

function Get-SantaDefaultOrganization {
    if (-not [string]::IsNullOrWhiteSpace($env:AZD_SANTA_ORGANIZATION)) { return $env:AZD_SANTA_ORGANIZATION }
    if (-not [string]::IsNullOrWhiteSpace($env:SANTA_ORGANIZATION)) { return $env:SANTA_ORGANIZATION }
    return 'Contoso'
}

function ConvertTo-OrganizationId {
    param([Parameter(Mandatory)][string] $Organization)
    $value = ($Organization.ToLowerInvariant() -replace '[^a-z0-9.-]', '-') -replace '-+', '-'
    $value = $value.Trim('.-')
    if ([string]::IsNullOrWhiteSpace($value)) { throw 'Organization must contain at least one letter or number.' }
    return $value
}

function New-SantaProfileSet {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [string] $Organization = 'Contoso',
        [string] $OutputPath = (Join-Path (Get-RepositoryRoot) 'profiles/generated')
    )
    $manifest = Get-ProfileManifest
    $orgId = ConvertTo-OrganizationId -Organization $Organization
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
    $outputs = @()
    foreach ($profileSpec in @($manifest.profiles | Sort-Object order)) {
        $source = Join-Path (Get-RepositoryRoot) ('profiles/templates/' + $profileSpec.template)
        $target = Join-Path $OutputPath ('{0:D2}-{1}.mobileconfig' -f [int]$profileSpec.order, $profileSpec.id)
        $content = (Get-Content -LiteralPath $source -Raw).Replace('{{ORGANIZATION}}', [System.Security.SecurityElement]::Escape($Organization)).Replace('{{ORG_ID}}', $orgId)
        if ($PSCmdlet.ShouldProcess($target, 'Generate Santa configuration profile')) {
            [System.IO.File]::WriteAllText($target, $content, [System.Text.UTF8Encoding]::new($false))
        }
        $outputs += $target
    }
    return $outputs
}

function Test-SantaProfileSet {
    [CmdletBinding()]
    param([string] $ProfilePath = (Join-Path (Get-RepositoryRoot) 'profiles/generated'))
    $manifest = Get-ProfileManifest
    $lock = Get-SantaLock
    $expected = @($manifest.profiles | Sort-Object order | ForEach-Object { '{0:D2}-{1}.mobileconfig' -f [int]$_.order, $_.id })
    $actual = @(Get-ChildItem -LiteralPath $ProfilePath -Filter '*.mobileconfig' -File | Sort-Object Name | Select-Object -ExpandProperty Name)
    if (($expected -join '|') -ne ($actual -join '|')) { throw "Generated profile set or order is invalid. Expected: $($expected -join ', '). Actual: $($actual -join ', ')." }
    foreach ($name in $actual) {
        $raw = Get-Content -LiteralPath (Join-Path $ProfilePath $name) -Raw
        try { [void][xml]$raw } catch { throw "Profile '$name' is not valid XML: $($_.Exception.Message)" }
        if ($raw -match '\{\{[^}]+\}\}') { throw "Profile '$name' contains an unresolved token." }
        if ($name -ne '50-notifications.mobileconfig' -and $raw -notmatch [regex]::Escape($lock.identity.teamId)) { throw "Profile '$name' does not bind the pinned Team ID." }
        if ($raw -match 'com\.northpolesec\.santa\.netd') { throw "Baseline profile '$name' unexpectedly enables the Workshop-only network extension." }
    }
    $config = Get-Content -LiteralPath (Join-Path $ProfilePath '40-configuration.mobileconfig') -Raw
    if ($config -notmatch '<key>ClientMode</key><integer>1</integer>') { throw 'Baseline configuration is not pinned to MONITOR mode (ClientMode 1).' }
    if ($config -match '<string>TEAMID</string>') { throw 'Baseline static rules must use narrow signing IDs, not a broad Team ID rule.' }
    return [pscustomobject]@{ valid = $true; profiles = $actual; release = $lock.release.tag; mode = 'MONITOR' }
}

function Test-SantaPackageHash {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Path)
    $lock = Get-SantaLock
    $item = Get-Item -LiteralPath $Path
    if ($item.Length -ne [long]$lock.package.size) { throw "Package size mismatch. Expected $($lock.package.size), found $($item.Length)." }
    $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $lock.package.sha256) { throw "Package SHA-256 mismatch. Expected $($lock.package.sha256), found $actual." }
    return $true
}

function Get-SantaTextSha256 {
    param([Parameter(Mandatory)][string] $Text)
    $bytes = [Text.Encoding]::UTF8.GetBytes($Text)
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
}

function Get-SantaPackageCheckOutputDigests {
    param(
        [Parameter(Mandatory)][string] $PackageSha256,
        [Parameter(Mandatory)][string] $Identifier,
        [Parameter(Mandatory)][string] $Version
    )
    # Receipt 1.1 hashes the SHA-256 text and identifier|version as UTF-8, with no trailing newline.
    return [ordered]@{
        sha256 = Get-SantaTextSha256 -Text $PackageSha256
        packageMetadata = Get-SantaTextSha256 -Text "$Identifier|$Version"
    }
}

function Test-SantaPackageVerificationReceipt {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Path,
        [string] $PackagePath
    )
    $root = Get-RepositoryRoot
    $schemaPath = Join-Path $root 'schemas/package-verification.schema.json'
    $raw = Get-Content -LiteralPath $Path -Raw
    if (-not ($raw | Test-Json -SchemaFile $schemaPath -ErrorAction Stop)) {
        throw 'Package verification receipt does not satisfy its schema.'
    }
    $receipt = $raw | ConvertFrom-Json
    $lock = Get-SantaLock
    $expected = [ordered]@{
        releaseTag = [string] $lock.release.tag
        assetName = [string] $lock.package.assetName
        size = [long] $lock.package.size
        sha256 = [string] $lock.package.sha256
        identifier = [string] $lock.package.packageIdentifier
        version = [string] $lock.package.packageVersion
        teamId = [string] $lock.identity.teamId
        installerCertificateCommonName = [string] $lock.identity.expectedInstallerCertificateCommonName
    }
    $actual = [ordered]@{
        releaseTag = [string] $receipt.releaseTag
        assetName = [string] $receipt.package.assetName
        size = [long] $receipt.package.size
        sha256 = [string] $receipt.package.sha256
        identifier = [string] $receipt.package.identifier
        version = [string] $receipt.package.version
        teamId = [string] $receipt.identity.teamId
        installerCertificateCommonName = [string] $receipt.identity.installerCertificateCommonName
    }
    foreach ($key in $expected.Keys) {
        if ($actual[$key] -cne $expected[$key]) {
            throw "Package verification receipt $key does not match the release lock."
        }
    }
    $expectedDigests = Get-SantaPackageCheckOutputDigests -PackageSha256 $expected.sha256 -Identifier $expected.identifier -Version $expected.version
    foreach ($check in $expectedDigests.Keys) {
        if ($receipt.checks.$check.outputSha256 -cne $expectedDigests[$check]) {
            throw "Package verification receipt checks.$check.outputSha256 does not match the expected output digest."
        }
    }
    if ($PackagePath) { Test-SantaPackageHash -Path $PackagePath | Out-Null }
    return $true
}

function Get-SantaProfileCleanupPlan {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $ReceiptPath)
    $root = Get-RepositoryRoot
    $schemaPath = Join-Path $root 'schemas/intune-profile-receipt.schema.json'
    $raw = Get-Content -LiteralPath $ReceiptPath -Raw
    if (-not ($raw | Test-Json -SchemaFile $schemaPath -ErrorAction Stop)) {
        throw 'Intune profile receipt does not satisfy its schema.'
    }
    $receipt = $raw | ConvertFrom-Json
    $lock = Get-SantaLock
    if ([string] $receipt.release -ne [string] $lock.release.tag) {
        throw 'Intune profile receipt release does not match the release lock.'
    }
    if ([string] $receipt.package.status -ne 'not-uploaded') {
        throw 'Package cleanup and endpoint removal evidence are required before profile cleanup can be planned.'
    }
    $expectedIds = @((Get-ProfileManifest).profiles | Sort-Object order | ForEach-Object { [string] $_.id })
    $actualIds = @($receipt.profiles | ForEach-Object { [string] $_.id })
    $expectedIdSet = (($expectedIds | Sort-Object) -join '|')
    $actualIdSet = (($actualIds | Sort-Object) -join '|')
    if ($expectedIdSet -cne $actualIdSet) {
        throw 'Intune profile receipt does not contain the exact expected profile IDs.'
    }
    $pilotGroupId = [string] $receipt.pilotGroup.id
    foreach ($receiptProfile in @($receipt.profiles)) {
        if ([string] $receiptProfile.assignmentGroupId -ne $pilotGroupId) {
            throw "Profile '$($receiptProfile.id)' is scoped outside the recorded pilot group."
        }
    }
    $operations = @(
        $receipt.profiles |
            Sort-Object { [array]::IndexOf($expectedIds, [string] $_.id) } -Descending |
            ForEach-Object {
                [ordered]@{
                    action = 'delete-template-owned-profile'
                    profileId = [string] $_.id
                    objectId = [string] $_.objectId
                    expectedDisplayName = [string] $_.displayName
                    assignmentGroupId = $pilotGroupId
                    guard = 'exact receipt object ID and ownership marker must match at apply time'
                }
            }
    )
    return [pscustomobject] [ordered]@{
        schemaVersion = '1.0'
        mode = 'what-if'
        performsMutation = $false
        tenantId = [string] $receipt.tenantId
        pilotGroupId = $pilotGroupId
        release = [string] $receipt.release
        packageStatus = [string] $receipt.package.status
        operations = $operations
    }
}

function Assert-SantaAssignmentCollection {
    param([object] $Response)
    if ($Response -isnot [pscustomobject] -or $null -ne $Response.PSObject.Properties['@odata.nextLink'] -or
        $null -eq $Response.PSObject.Properties['value'] -or $Response.value -isnot [array]) {
        throw 'Assignment inventory is incomplete or malformed.'
    }
    $count = $Response.PSObject.Properties['@odata.count']
    if ($null -ne $count -and (($count.Value -isnot [int] -and $count.Value -isnot [long]) -or
        $count.Value -ne $Response.value.Count)) {
        throw 'Assignment inventory returned invalid @odata.count.'
    }
}

function Test-SantaPilotAssignment {
    param([object] $Assignment, [Parameter(Mandatory)][string] $GroupId)
    if ($Assignment -isnot [pscustomobject] -or $null -eq $Assignment.PSObject.Properties['target'] -or
        $Assignment.target -isnot [pscustomobject]) { return $false }
    $target = $Assignment.target
    $type = $target.PSObject.Properties['@odata.type']
    $group = $target.PSObject.Properties['groupId']
    if (-not $type -or $type.Value -isnot [string] -or
        -not $type.Value.Equals('#microsoft.graph.groupAssignmentTarget', [StringComparison]::OrdinalIgnoreCase) -or
        -not $group -or $group.Value -isnot [string] -or
        -not $group.Value.Equals($GroupId, [StringComparison]::OrdinalIgnoreCase)) { return $false }
    $filterId = $target.PSObject.Properties['deviceAndAppManagementAssignmentFilterId']
    $filterType = $target.PSObject.Properties['deviceAndAppManagementAssignmentFilterType']
    return (-not $filterId -or $null -eq $filterId.Value -or ($filterId.Value -is [string] -and $filterId.Value.Length -eq 0)) -and
        (-not $filterType -or $null -eq $filterType.Value -or ($filterType.Value -is [string] -and $filterType.Value.Equals('none', [StringComparison]::OrdinalIgnoreCase)))
}

function Test-SantaIntuneProfileReport {
    [CmdletBinding()]
    param([Parameter(Mandatory)][psobject] $State, [switch] $GroupScoped)
    $manifest = Get-ProfileManifest
    $lock = Get-SantaLock
    $failures = [System.Collections.Generic.List[string]]::new()
    $expectedIds = @($manifest.profiles | Sort-Object order | ForEach-Object { [string] $_.id })
    $actualIds = @($State.profiles | ForEach-Object { [string] $_.id })
    if ((($expectedIds | Sort-Object) -join '|') -cne (($actualIds | Sort-Object) -join '|')) {
        $failures.Add('profiles:exact-set')
    }
    if (@($actualIds | Sort-Object -Unique).Count -ne $expectedIds.Count) {
        $failures.Add('profiles:unique')
    }
    if ([string] $State.release -cne [string] $lock.release.tag) {
        $failures.Add('release:lock')
    }

    $pilotGroupId = [string] $State.pilotGroup.id
    $groupSuffix = if ($GroupScoped) { " [$(([guid]$pilotGroupId).ToString('D'))]" } else { '' }
    $pilotDeviceBound = (
        [string] $State.pilotGroup.memberId -ceq [string] $State.pilotDevice.entraObjectId -and
        -not [string]::IsNullOrWhiteSpace([string] $State.pilotDevice.aadDeviceId) -and
        -not [string]::IsNullOrWhiteSpace([string] $State.pilotDevice.managedDeviceId) -and
        [string] $State.pilotDevice.operatingSystem -ieq 'macOS'
    )
    if (-not $pilotDeviceBound) { $failures.Add('pilot-device:binding') }
    $assignmentProven = $true
    $requiredProfilesDelivered = $true
    $profileStatusRowCount = 0
    $inlineReport = $State.schemaVersion -ceq '1.3'
    $pilotDeviceConfigurationStateCount = if ($inlineReport) { 0 } else { @($State.pilotDevice.configurationStates).Count }
    foreach ($spec in @($manifest.profiles | Sort-Object order)) {
        $profileMatches = @($State.profiles | Where-Object id -eq $spec.id)
        if ($profileMatches.Count -ne 1) {
            $assignmentProven = $false
            if ($spec.required) { $requiredProfilesDelivered = $false }
            continue
        }
        $statusProfile = $profileMatches[0]
        $expectedName = "Santa $($lock.release.tag) - $($spec.id)"
        $expectedName += $groupSuffix
        $expectedDescription = "[azd-santa:$($lock.release.tag):$($spec.id)]$groupSuffix Template-owned Intune profile."
        if ([string] $statusProfile.displayName -cne $expectedName -or [string] $statusProfile.description -cne $expectedDescription) {
            $failures.Add("profile:$($spec.id):ownership")
            $assignmentProven = $false
        }
        $groupIds = @($statusProfile.assignment.groupIds | ForEach-Object { [string] $_ } | Sort-Object -Unique)
        if (-not [bool] $statusProfile.assignment.exactPilotOnly -or $groupIds.Count -ne 1 -or $groupIds[0] -cne $pilotGroupId) {
            $failures.Add("profile:$($spec.id):assignment")
            $assignmentProven = $false
        }
        $rows = @($statusProfile.deviceStatuses)
        $profileStatusRowCount += $rows.Count
        if ($spec.required) {
            if ($inlineReport) {
                $evidence = $State.pilotDevice.configurationPoliciesReport
                $matchesForPolicy = @($evidence.rows | Where-Object policyId -EQ $statusProfile.objectId)
                if ($evidence.source -cne 'getConfigurationPoliciesReportForDevice' -or $matchesForPolicy.Count -ne 1 -or
                    $matchesForPolicy[0].policyName -cne $expectedName -or
                    $matchesForPolicy[0].intuneDeviceId -ine $State.pilotDevice.managedDeviceId -or
                    $matchesForPolicy[0].deviceName -cne $State.pilotDevice.deviceName -or
                    ($matchesForPolicy[0].policyStatus -isnot [int] -and $matchesForPolicy[0].policyStatus -isnot [long]) -or
                    $matchesForPolicy[0].policyStatus -ne 2 -or $matchesForPolicy[0].reportStatus -cne 'Succeeded') {
                    $failures.Add("profile:$($spec.id):device-policy-report")
                    $requiredProfilesDelivered = $false
                }
            } else {
                $deviceStateMatches = @($State.pilotDevice.configurationStates | Where-Object id -eq $statusProfile.objectId)
                if ($deviceStateMatches.Count -ne 1) {
                    $failures.Add("profile:$($spec.id):pilot-device-state")
                    $requiredProfilesDelivered = $false
                } elseif ([string] $deviceStateMatches[0].state -inotmatch '^(succeeded|remediated)$') {
                    $failures.Add("profile:$($spec.id):$([string] $deviceStateMatches[0].state)")
                    $requiredProfilesDelivered = $false
                }
            }
            if ([int] $statusProfile.overview.errorCount -gt 0 -or [int] $statusProfile.overview.failedCount -gt 0) {
                $failures.Add("profile:$($spec.id):overview")
                $requiredProfilesDelivered = $false
            }
            $statusSuffix = "_$($statusProfile.objectId)_$($State.pilotDevice.managedDeviceId)"
            $pilotRows = @($rows | Where-Object {
                [string] $_.id -clike "*$statusSuffix" -and
                [string] $_.deviceDisplayName -ceq [string] $State.pilotDevice.deviceName
            })
            if ($pilotRows.Count -ne 1 -or [string] $pilotRows[0].status -notin @('succeeded','remediated','compliant') -or
                [DateTimeOffset] $pilotRows[0].lastReportedDateTime -lt [DateTimeOffset] $statusProfile.lastModifiedDateTime) {
                $failures.Add("profile:$($spec.id):fresh-device-status")
                $requiredProfilesDelivered = $false
            }
        }
    }
    return [pscustomobject] [ordered]@{
        assignmentProven = $assignmentProven
        pilotDeviceBound = $pilotDeviceBound
        pilotDeviceConfigurationStateCount = $pilotDeviceConfigurationStateCount
        profileStatusRowCount = $profileStatusRowCount
        requiredProfilesDelivered = $requiredProfilesDelivered
        deliveryReadiness = ($assignmentProven -and $pilotDeviceBound -and $requiredProfilesDelivered -and $failures.Count -eq 0)
        failures = @($failures)
    }
}

function Test-EndpointState {
    [CmdletBinding()]
    param([Parameter(Mandatory)][psobject] $State)
    $lock = Get-SantaLock
    $failures = [System.Collections.Generic.List[string]]::new()
    foreach ($required in 'system-extension','tcc','service-management','configuration') {
        $entry = @($State.profiles | Where-Object id -eq $required)
        if ($entry.Count -ne 1 -or $entry[0].state -ne 'succeeded') { $failures.Add("profile:$required") }
    }
    if ($State.package.state -ne 'installed') { $failures.Add('package:installed') }
    if ($State.package.version -ne $lock.package.bundleShortVersion) { $failures.Add('package:version') }
    if ($State.santa.mode -ne 'MONITOR') { $failures.Add('santa:monitor') }
    if (-not $State.santa.doctorHealthy) { $failures.Add('santa:doctor') }
    if ($State.systemExtension.bundleId -ne 'com.northpolesec.santa.daemon' -or $State.systemExtension.state -ne 'activated enabled') { $failures.Add('system-extension:active') }
    if ($State.santa.syncConfigured -and -not $State.santa.lastSyncSucceeded) { $failures.Add('sync:success') }
    if ($State.lastCheckAgeMinutes -gt 1440) { $failures.Add('evidence:stale') }
    return [pscustomobject]@{ ready = ($failures.Count -eq 0); failures = @($failures) }
}

function Get-RulePrecedence {
    param([Parameter(Mandatory)][string] $RuleType)
    $order = @{ CDHASH = 1; BINARY = 2; SIGNINGID = 3; CERTIFICATE = 4; TEAMID = 5; SCOPE = 6; CLIENTMODE = 7; TRANSITIVE = 8 }
    $key = $RuleType.ToUpperInvariant()
    if (-not $order.ContainsKey($key)) { throw "Unsupported Santa rule type '$RuleType'." }
    return $order[$key]
}

function ConvertFrom-SantactlStatus {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Text)
    $values = @{}
    foreach ($line in ($Text -split "`r?`n")) {
        if ($line -match '^\s*(?<key>[^|]+?)\s*\|\s*(?<value>.*?)\s*$') {
            $values[$Matches.key.Trim()] = $Matches.value.Trim()
        }
    }
    if (-not $values.ContainsKey('Mode')) { throw 'santactl status output did not contain a Mode field.' }
    return [pscustomobject]@{
        mode = $values['Mode'].ToUpperInvariant()
        syncConfigured = $values.ContainsKey('Sync Server') -and -not [string]::IsNullOrWhiteSpace($values['Sync Server'])
        lastSuccessfulFullSync = if ($values.ContainsKey('Last Successful Full Sync')) { $values['Last Successful Full Sync'] } else { $null }
        values = $values
    }
}

function Invoke-SyncFixture {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Path)
    $fixture = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    if ($fixture.protocol -ne 'santa.sync.v1') { throw "Unsupported sync protocol '$($fixture.protocol)'." }
    $expectedStages = @('preflight','eventUpload','ruleDownload','postflight')
    if ((@($fixture.stages.name) -join '|') -ne ($expectedStages -join '|')) { throw 'Sync stages are missing or out of order.' }
    foreach ($stage in $fixture.stages) { if ([int]$stage.status -ne 200) { throw "Sync stage '$($stage.name)' failed with HTTP $($stage.status)." } }
    $eventIds = @($fixture.events | ForEach-Object event_id)
    $uniqueEventIds = @($eventIds | Sort-Object -Unique)
    $seen = [System.Collections.Generic.HashSet[string]]::new()
    $rules = @()
    foreach ($page in $fixture.rulePages) {
        if (-not $seen.Add([string]$page.cursor)) { throw "Rule cursor cycle detected at '$($page.cursor)'." }
        $rules += @($page.rules)
    }
    if ($fixture.rulePages[-1].nextCursor) { throw 'Final rule page must have an empty next cursor.' }
    return [pscustomobject]@{
        protocol = $fixture.protocol
        cleanSync = [bool]$fixture.cleanSync
        uploadedEventCount = $uniqueEventIds.Count
        duplicateEventCount = $eventIds.Count - $uniqueEventIds.Count
        appliedRuleCount = $rules.Count
        postflight = 'succeeded'
    }
}

Export-ModuleMember -Function Get-SantaLock, Get-ProfileManifest, Get-SantaDefaultOrganization, New-SantaProfileSet, Test-SantaProfileSet, Test-SantaPackageHash, Get-SantaTextSha256, Get-SantaPackageCheckOutputDigests, Test-SantaPackageVerificationReceipt, Get-SantaProfileCleanupPlan, Assert-SantaAssignmentCollection, Test-SantaPilotAssignment, Test-SantaIntuneProfileReport, Test-EndpointState, Get-RulePrecedence, ConvertFrom-SantactlStatus, Invoke-SyncFixture
