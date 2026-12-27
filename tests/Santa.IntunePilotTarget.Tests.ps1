#Requires -Version 7.6
Describe 'Intune pilot exact target enumeration' {
    BeforeAll {
        $root = Split-Path -Parent $PSScriptRoot
        $pilot = Join-Path $TestDrive 'pilot'
        New-Item -ItemType Directory -Path $pilot | Out-Null
        foreach ($directory in 'scripts', 'profiles', 'schemas') {
            Copy-Item (Join-Path $root $directory) -Destination $pilot -Recurse
        }
        New-Item -ItemType Directory -Path (Join-Path $pilot 'package') | Out-Null
        Copy-Item (Join-Path $root 'package/santa.lock.json') (Join-Path $pilot 'package')

        $status = Get-Content -Raw (Join-Path $PSScriptRoot 'fixtures/intune/profile-status-success.json') | ConvertFrom-Json -DateKind String
        $status.collectedAt = [DateTimeOffset]::UtcNow.ToString('o')
        $status.pilotGroup.memberId = '55555555-5555-4555-8555-55555555555a'
        $status.pilotDevice.entraObjectId = $status.pilotGroup.memberId
        $status.pilotDevice.aadDeviceId = '66666666-6666-4666-8666-66666666666b'
        $statusPath = Join-Path $TestDrive 'profile-status-input.json'
        $status | ConvertTo-Json -Depth 30 | Set-Content $statusPath
        $inputReceipt = Get-Content -Raw (Join-Path $PSScriptRoot 'fixtures/intune/profile-receipt.json') | ConvertFrom-Json
        $inputReceipt.pilotGroup | Add-Member NoteProperty memberId $status.pilotGroup.memberId
        $inputReceiptPath = Join-Path $TestDrive 'profile-receipt-input.json'
        $inputReceipt | ConvertTo-Json -Depth 10 | Set-Content $inputReceiptPath
        $outputPath = Join-Path $TestDrive 'output.json'

        function Get-MgContext {
            [CmdletBinding()]
            param()
            [pscustomobject]@{
                TenantId = $status.tenantId
                Account = $status.account
                Environment = 'Global'
                AuthType = 'UserProvidedAccessToken'
                Scopes = @('DeviceManagementConfiguration.ReadWrite.All', 'DeviceManagementConfiguration.Read.All',
                    'DeviceManagementManagedDevices.Read.All', 'Device.Read.All', 'Group.Read.All', 'DeviceManagementApps.ReadWrite.All')
            }
        }
        function Connect-MgGraph {
            param($TenantId, $Scopes, $ContextScope, [switch] $NoWelcome)
            if ($ContextScope -ne 'Process') { throw 'Unexpected authentication' }
            $authScopes.Add($Scopes -join '|')
        }
        function Get-MgEnvironment {
            [pscustomobject]@{ Name = 'Global'; GraphEndpoint = 'https://graph.microsoft.com' }
        }
        function Invoke-MgGraphRequest {
            param($Method, $Uri, $OutputType, $Body, $ContentType)
            $requests.Add($Uri)
            if ($stateFailure -and $Uri -match '/deviceConfigurationStates\?') { throw $stateFailure }
            if ($stateFailure -and $Uri -ceq '/beta/deviceManagement/reports/getConfigurationPoliciesReportForDevice') {
                $Method | Should -BeExactly 'POST'
                $OutputType | Should -BeExactly 'Json'
                (ConvertFrom-Json $Body).filter | Should -BeExactly "(IntuneDeviceId eq '$deviceId') and (PolicyBaseTypeName eq 'Microsoft.Management.Services.Api.DeviceConfiguration')"
                return $inline | ConvertTo-Json -Depth 8
            }
            if ($publisherGraph -and $Uri -match '/(mobileApps|deviceConfigurations)(?:[/?]|$)') {
                return & $publisherGraph $Method $Uri $Body
            }
            if ($Method -ne 'GET' -or $OutputType -ne 'PSObject') { throw "Unexpected Graph request $Method $Uri" }
            switch -Regex ($Uri) {
                '/groups/[^/?]+\?' {
                    return [pscustomobject]@{
                        id = $status.pilotGroup.id; displayName = $status.pilotGroup.displayName
                        securityEnabled = $true; mailEnabled = $false; groupTypes = @(); membershipRule = $null
                    }
                }
                '/members\?' { return $members }
                '/v1.0/devices/[^/?]+\?' {
                    return [pscustomobject]@{ id = $member.id; deviceId = $member.deviceId; displayName = $member.displayName; accountEnabled = $true }
                }
                '/managedDevices\?' { return $managedDevices }
                '/deviceConfigurationStates$' { throw 'Unexpected URI without query' }
                '/deviceConfigurationStates\?' { return $deviceStates }
                '/deviceConfigurations(?:/[^/?]+)?\?|/mobileApps\?' { throw 'Reached downstream inventory' }
                default { throw "Unexpected Graph URI $Uri" }
            }
        }
    }

    BeforeEach {
        $stateFailure = $null
        $publisherGraph = $null
        $status | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $statusPath
        $requests = [System.Collections.Generic.List[string]]::new()
        $authScopes = [System.Collections.Generic.List[string]]::new()
        $member = [pscustomobject]@{
            '@odata.type' = '#microsoft.graph.device'
            id = $status.pilotGroup.memberId
            deviceId = $status.pilotDevice.aadDeviceId
            displayName = $status.pilotDevice.deviceName
            operatingSystem = 'macOS'
        }
        $members = [pscustomobject]@{ value = @($member) }
        $managedDevices = [pscustomobject]@{
            value = @([pscustomobject]@{
                id = $status.pilotDevice.managedDeviceId
                azureADDeviceId = $member.deviceId
                deviceName = $member.displayName
                operatingSystem = 'macOS'
                serialNumber = $status.pilotDevice.serialNumber
                managementState = 'managed'
                osVersion = $status.pilotDevice.osVersion
                complianceState = $status.pilotDevice.complianceState
                lastSyncDateTime = $status.pilotDevice.lastSyncDateTime
            })
        }
        $deviceStates = [pscustomobject]@{ value = @() }
        $target = @{ TenantId = $status.tenantId; ExpectedAccount = $status.account; ExpectedDeviceName = $member.displayName }
        $publish = @{ PilotGroupId = $status.pilotGroup.id; ReceiptPath = $outputPath; Apply = $true; Confirm = $false }
    }

    It 'uses a complete device policy report only on explicit throttling for <Scenario>' -ForEach @(
        @{ Scenario = 'fresh compliant'; Ready = $true }
        @{ Scenario = 'mixed retries'; Reject = '*429 in message*' }
        @{ Scenario = 'wrong code'; Reject = '*429 in message*' }
        @{ Scenario = 'message only'; Reject = '*429 in message*' }
        @{ Scenario = 'partial'; Reject = '*Incomplete device policy report*' }
        @{ Scenario = 'string count'; Reject = '*Incomplete device policy report*' }
        @{ Scenario = 'duplicate column'; Reject = '*Invalid device policy report column*' }
        @{ Scenario = 'short row'; Reject = '*Malformed device policy report row*' }
        @{ Scenario = 'wrong enrollment'; Reject = '*Invalid device policy status or enrollment*' }
        @{ Scenario = 'string status'; Reject = '*Invalid device policy status or enrollment*' }
        @{ Scenario = 'duplicate policy' }
        @{ Scenario = 'missing policy' }
        @{ Scenario = 'wrong name' }
        @{ Scenario = 'unknown status' }
        @{ Scenario = 'conflicting result' }
        @{ Scenario = 'stale' }
        @{ Scenario = 'overview error' }
        @{ Scenario = 'legacy error' }
    ) {
        param($Scenario, $Reject, $Ready = $false)
        $outputPath = Join-Path $TestDrive "inline-$Scenario.json"
        $fixtures = (Get-Content -Raw $statusPath | ConvertFrom-Json -DateKind String).profiles
        $deviceId = $managedDevices.value[0].id
        $columns = 'PolicyName','PolicyId','DeviceName','IntuneDeviceId','PolicyStatus','ReportStatus','TemplateVersion','PspdpuLastModifiedTimeUtc'
        $inline = @{
            Schema = @($columns | ForEach-Object { @{ Column = $_ } })
            TotalRowCount = 5
            Values = @(foreach ($profile in $fixtures) {
                foreach ($row in $profile.deviceStatuses) { $row.status = 'compliant' }
                ,@($profile.displayName,$profile.objectId,$member.displayName,$deviceId,2,'Succeeded',0,'2026-09-21T19:00:00')
            })
        }
        $cause = [Exception]::new('429 in message')
        if ($Scenario -ne 'message only') {
            $cause | Add-Member NoteProperty ResponseStatusCode ($Scenario -eq 'wrong code' ? 403 : 429)
        }
        $lastCause = $Scenario -eq 'mixed retries' ? [Exception]::new('unknown') : $cause
        $stateFailure = [AggregateException]::new([Exception[]]@($cause,$cause,$cause,$lastCause))
        switch ($Scenario) {
            'partial' { $inline.TotalRowCount++ }
            'string count' { $inline.TotalRowCount = '5' }
            'duplicate column' { $inline.Schema[0].Column = 'PolicyId' }
            'short row' { $inline.Values[0] = @(1) }
            'wrong enrollment' { $inline.Values[0][3] = $member.id }
            'string status' { $inline.Values[0][4] = '2' }
            'duplicate policy' { $inline.Values += ,$inline.Values[0]; $inline.TotalRowCount++ }
            'missing policy' { $inline.Values = $inline.Values[1..4]; $inline.TotalRowCount-- }
            'wrong name' { $inline.Values[0][0] = 'Other' }
            'unknown status' { $inline.Values[0][4] = 3 }
            'conflicting result' { $inline.Values[0][5] = 'Error' }
            'stale' { $fixtures[0].deviceStatuses[0].lastReportedDateTime = '2026-09-21T19:00:00Z' }
            'overview error' { $fixtures[0].overview.errorCount = 1 }
            'legacy error' { $fixtures[0].deviceStatuses[0].status = 'error' }
        }
        $publisherGraph = {
            param($Method, $Uri, $Body)
            $fixture = $fixtures | Where-Object { $Uri.Contains($_.objectId) }
            if ($Uri -like '*/assignments?*') {
                return [pscustomobject]@{ value = @(@{ target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = $inputReceipt.pilotGroup.id } }) }
            }
            if ($Uri -like '*/deviceStatusOverview') { return $fixture.overview }
            if ($Uri -like '*/deviceStatuses?*') { return [pscustomobject]@{ value = $fixture.deviceStatuses } }
            return [pscustomobject]@{ id = $fixture.objectId; displayName = $fixture.displayName; description = $fixture.description; lastModifiedDateTime = $fixture.lastModifiedDateTime }
        }
        $collect = { & (Join-Path $pilot 'scripts/Get-SantaIntuneProfileStatus.ps1') @target -ReceiptPath $inputReceiptPath -OutputPath $outputPath }
        if ($Reject) {
            $collect | Should -Throw $Reject
            $requests.Count | Should -Be ($Scenario -in 'wrong code','message only','mixed retries' ? 5 : 6)
        } else {
            $result = & $collect
            $result.summary.deliveryReadiness | Should -Be $Ready
            $result.summary.pilotDeviceConfigurationStateCount | Should -Be 0
            $result.schemaVersion | Should -BeExactly '1.3'
            $saved = Get-Content -Raw $outputPath | ConvertFrom-Json
            (Test-SantaIntuneProfileReport -State $saved).deliveryReadiness | Should -Be $Ready
        }
    }

    It '<Path> handles the exact target boundary for <Scenario>' -ForEach @(
        @{ Path = 'profiles'; Scenario = 'group continuation'; Link = 'https://graph.microsoft.com/next'; StopAt = '/members\?'; Calls = 2; ErrorText = '*membership is incomplete*' }
        @{ Path = 'profiles'; Scenario = 'complete target'; StopAt = '/deviceConfigurations\?'; Calls = 3; ErrorText = '*Reached downstream inventory*' }
        @{ Path = 'package'; Scenario = 'group continuation'; Link = $false; StopAt = '/members\?'; Calls = 2; ErrorText = '*membership is incomplete*' }
        @{ Path = 'package'; Scenario = 'changed Entra object ID'; Field = 'id'; LiveId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'; StopAt = '/members\?'; Calls = 2; ErrorText = '*identity does not match*' }
        @{ Path = 'package'; Scenario = 'changed AAD device ID'; Field = 'deviceId'; LiveId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'; StopAt = '/members\?'; Calls = 2; ErrorText = '*identity does not match*' }
        @{ Path = 'package'; Scenario = 'malformed ID'; Field = 'deviceId'; LiveId = 'not-a-guid'; StopAt = '/members\?'; Calls = 2; ErrorText = '*identity does not match*' }
        @{ Path = 'package'; Scenario = 'missing ID'; Field = 'id'; StopAt = '/members\?'; Calls = 2; ErrorText = '*identity does not match*' }
        @{ Path = 'package'; Scenario = 'space-padded Entra object ID in both responses'; PaddedField = 'id'; StopAt = '/members\?'; Calls = 2; ErrorText = '*identity does not match*' }
        @{ Path = 'package'; Scenario = 'space-padded AAD device ID in both responses'; PaddedField = 'deviceId'; StopAt = '/members\?'; Calls = 2; ErrorText = '*identity does not match*' }
        @{ Path = 'package'; Scenario = 'same serial and Entra IDs after re-enrollment'; ManagedField = 'id'; ManagedValue = '88888888-8888-4888-8888-888888888888' }
        @{ Path = 'package'; Scenario = 'foreign Entra registration'; ManagedField = 'azureADDeviceId'; ManagedValue = '88888888-8888-4888-8888-888888888888' }
        @{ Path = 'package'; Scenario = 'noncanonical managed ID'; ManagedField = 'id'; ManagedValue = ' 77777777-7777-4777-8777-777777777777 ' }
        @{ Path = 'package'; Scenario = 'zero managed ID'; ManagedField = 'id'; ManagedValue = '00000000-0000-0000-0000-000000000000' }
        @{ Path = 'package'; Scenario = 'nonscalar Entra registration'; ManagedField = 'azureADDeviceId'; ManagedValue = @('66666666-6666-4666-8666-66666666666b') }
        @{ Path = 'package'; Scenario = 'wrong-case device name'; ManagedField = 'deviceName'; ManagedValue = 'pilot-mac' }
        @{ Path = 'package'; Scenario = 'foreign operating system'; ManagedField = 'operatingSystem'; ManagedValue = 'Windows' }
        @{ Path = 'package'; Scenario = 'wrong-case serial'; ManagedField = 'serialNumber'; ManagedValue = 'c00000000000' }
        @{ Path = 'package'; Scenario = 'serial with an extra Unicode character'; ManagedField = 'serialNumber'; ManagedValue = ('C' + [char]0x00ad + '00000000000') }
        @{ Path = 'package'; Scenario = 'blank serial'; ManagedField = 'serialNumber'; ManagedValue = ' ' }
        @{ Path = 'package'; Scenario = 'missing serial'; ManagedField = 'serialNumber' }
        @{ Path = 'package'; Scenario = 'managed-device continuation'; ManagedLink = 'https://graph.microsoft.com/next'; StopAt = '/managedDevices\?'; Calls = 3; ErrorText = '*managed-device lookup is incomplete*' }
        @{ Path = 'package'; Scenario = 'null managed-device continuation'; ManagedLink = $null; StopAt = '/managedDevices\?'; Calls = 3; ErrorText = '*managed-device lookup is incomplete*' }
        @{ Path = 'package'; Scenario = 'no managed records'; ManagedCount = 0; StopAt = '/managedDevices\?'; Calls = 3; ErrorText = '*did not return exactly one record*' }
        @{ Path = 'package'; Scenario = 'duplicate managed records'; ManagedCount = 2; StopAt = '/managedDevices\?'; Calls = 3; ErrorText = '*did not return exactly one record*' }
        @{ Path = 'package'; Scenario = 'non-array managed response'; ScalarManagedValue = $true; StopAt = '/managedDevices\?'; Calls = 3; ErrorText = '*managed-device lookup is incomplete*' }
        @{ Path = 'package'; Scenario = 'missing management state'; ManagedField = 'managementState'; GuardError = '*managementState*' }
        @{ Path = 'package'; Scenario = 'retiring enrollment'; ManagedField = 'managementState'; ManagedValue = 'retirePending'; GuardError = '*managementState*' }
        @{ Path = 'package'; Scenario = 'wiping enrollment'; ManagedField = 'managementState'; ManagedValue = 'wipeIssued'; GuardError = '*managementState*' }
        @{ Path = 'package'; Scenario = 'wrong-case management state'; ManagedField = 'managementState'; ManagedValue = 'Managed'; GuardError = '*managementState*' }
        @{ Path = 'package'; Scenario = 'array management state'; ManagedField = 'managementState'; ManagedValue = @('managed'); GuardError = '*managementState*' }
        @{ Path = 'package'; Scenario = 'count contradicts single row'; CollectionJson = '{"@odata.count":2}'; GuardError = '*invalid @odata.count*' }
        @{ Path = 'package'; Scenario = 'string count'; CollectionJson = '{"@odata.count":"1"}'; GuardError = '*invalid @odata.count*' }
        @{ Path = 'package'; Scenario = 'array count'; CollectionJson = '{"@odata.count":[1]}'; GuardError = '*invalid @odata.count*' }
        @{ Path = 'package'; Scenario = 'null count'; CollectionJson = '{"@odata.count":null}'; GuardError = '*invalid @odata.count*' }
        @{ Path = 'package'; Scenario = 'Boolean count'; CollectionJson = '{"@odata.count":true}'; GuardError = '*invalid @odata.count*' }
        @{ Path = 'package'; Scenario = 'floating point count'; CollectionJson = '{"@odata.count":1.0}'; GuardError = '*invalid @odata.count*' }
        @{ Path = 'package'; Scenario = 'foreign managed-device type'; RecordJson = '{"@odata.type":"#microsoft.graph.device"}'; GuardError = '*invalid @odata.type*' }
        @{ Path = 'package'; Scenario = 'wrong-case managed-device type'; RecordJson = '{"@odata.type":"#microsoft.graph.ManagedDevice"}'; GuardError = '*invalid @odata.type*' }
        @{ Path = 'package'; Scenario = 'array managed-device type'; RecordJson = '{"@odata.type":["#microsoft.graph.managedDevice"]}'; GuardError = '*invalid @odata.type*' }
        @{ Path = 'package'; Scenario = 'null managed-device type'; RecordJson = '{"@odata.type":null}'; GuardError = '*invalid @odata.type*' }
        @{ Path = 'package'; Scenario = 'complete target with valid OData metadata'; CollectionJson = '{"@odata.count":1}'; RecordJson = '{"@odata.type":"#microsoft.graph.managedDevice"}'; StopAt = '/mobileApps\?'; Calls = 4; ErrorText = '*Reached downstream inventory*' }
        @{ Path = 'package'; Scenario = 'complete target with uppercase live GUIDs'; StopAt = '/mobileApps\?'; Calls = 4; ErrorText = '*Reached downstream inventory*' }
        @{ Path = 'collector'; Scenario = 'group continuation'; Link = $null; StopAt = '/members\?'; Calls = 2; ErrorText = '*membership is incomplete*' }
        @{ Path = 'collector'; Scenario = 'managed-device continuation'; ManagedLink = 'https://graph.microsoft.com/next'; StopAt = '/managedDevices\?'; Calls = 4; ErrorText = '*managed-device lookup is incomplete*' }
        @{ Path = 'collector'; Scenario = 'device state continuation'; StateJson = '{"value":[],"@odata.nextLink":"https://graph.microsoft.com/next"}'; StopAt = '/deviceConfigurationStates\?'; Calls = 5; ErrorText = '*did not return a complete Graph collection*' }
        @{ Path = 'collector'; Scenario = 'null device state continuation'; StateJson = '{"value":[],"@odata.nextLink":null}'; StopAt = '/deviceConfigurationStates\?'; Calls = 5; ErrorText = '*did not return a complete Graph collection*' }
        @{ Path = 'collector'; Scenario = 'missing device state page'; StateJson = '{}'; StopAt = '/deviceConfigurationStates\?'; Calls = 5; ErrorText = '*did not return a complete Graph collection*' }
        @{ Path = 'collector'; Scenario = 'device state object instead of array'; StateJson = '{"value":{}}'; StopAt = '/deviceConfigurationStates\?'; Calls = 5; ErrorText = '*did not return a complete Graph collection*' }
        @{ Path = 'collector'; Scenario = 'contradictory device state count'; StateJson = '{"value":[],"@odata.count":1}'; StopAt = '/deviceConfigurationStates\?'; Calls = 5; ErrorText = '*invalid @odata.count*' }
        @{ Path = 'collector'; Scenario = 'string device state count'; StateJson = '{"value":[],"@odata.count":"0"}'; StopAt = '/deviceConfigurationStates\?'; Calls = 5; ErrorText = '*invalid @odata.count*' }
        @{ Path = 'collector'; Scenario = 'null device state row'; StateJson = '{"value":[null]}'; StopAt = '/deviceConfigurationStates\?'; Calls = 5; ErrorText = '*returned a malformed row*' }
        @{ Path = 'collector'; Scenario = 'array device state label'; StateJson = '{"value":[{"id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","displayName":["Example"],"state":"succeeded","version":1}]}'; StopAt = '/deviceConfigurationStates\?'; Calls = 5; ErrorText = '*invalid *displayName*' }
        @{ Path = 'collector'; Scenario = 'missing device state version'; StateJson = '{"value":[{"id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","displayName":"Example","state":"succeeded"}]}'; StopAt = '/deviceConfigurationStates\?'; Calls = 5; ErrorText = '*invalid *version*' }
        @{ Path = 'collector'; Scenario = 'null device state version'; StateJson = '{"value":[{"id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","displayName":"Example","state":"succeeded","version":null}]}'; StopAt = '/deviceConfigurationStates\?'; Calls = 5; ErrorText = '*invalid *version*' }
        @{ Path = 'collector'; Scenario = 'string device state version'; StateJson = '{"value":[{"id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","displayName":"Example","state":"succeeded","version":"1"}]}'; StopAt = '/deviceConfigurationStates\?'; Calls = 5; ErrorText = '*invalid *version*' }
        @{ Path = 'collector'; Scenario = 'floating point device state version'; StateJson = '{"value":[{"id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","displayName":"Example","state":"succeeded","version":1.0}]}'; StopAt = '/deviceConfigurationStates\?'; Calls = 5; ErrorText = '*invalid *version*' }
        @{ Path = 'collector'; Scenario = 'negative device state version'; StateJson = '{"value":[{"id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","displayName":"Example","state":"succeeded","version":-1}]}'; StopAt = '/deviceConfigurationStates\?'; Calls = 5; ErrorText = '*invalid *version*' }
        @{ Path = 'collector'; Scenario = 'complete target'; StopAt = '/deviceConfigurations/[^/?]+\?'; Calls = 6; ErrorText = '*Reached downstream inventory*' }
        @{ Path = 'collector'; Scenario = 'complete device states with matching count'; StateJson = '{"value":[{"id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","displayName":"Example","state":"succeeded","version":1}],"@odata.count":1}'; StopAt = '/deviceConfigurations/[^/?]+\?'; Calls = 6; ErrorText = '*Reached downstream inventory*' }
    ) {
        if ($_.ContainsKey('Link')) { $members | Add-Member NoteProperty '@odata.nextLink' $Link }
        if ($_.ContainsKey('ManagedLink')) { $managedDevices | Add-Member NoteProperty '@odata.nextLink' $ManagedLink }
        if ($_.ContainsKey('ManagedCount')) { $managedDevices.value *= $ManagedCount }
        if ($StateJson) { $deviceStates = ConvertFrom-Json $StateJson }
        if ($ScalarManagedValue) { $managedDevices.value = $managedDevices.value[0] }
        if ($ManagedField) {
            if ($_.ContainsKey('ManagedValue')) { $managedDevices.value[0].$ManagedField = $ManagedValue }
            else { $managedDevices.value[0].PSObject.Properties.Remove($ManagedField) }
            $StopAt = '/managedDevices\?'
            $Calls = 3
            $ErrorText = '*Current Intune enrollment does not match*'
        }
        if ($CollectionJson) {
            $managedDevices | Add-Member NoteProperty '@odata.count' (ConvertFrom-Json $CollectionJson).'@odata.count'
        }
        if ($RecordJson) {
            $managedDevices.value[0] | Add-Member NoteProperty '@odata.type' (ConvertFrom-Json $RecordJson).'@odata.type'
        }
        if ($GuardError) {
            $StopAt = '/managedDevices\?'
            $Calls = 3
            $ErrorText = $GuardError
        }
        if ($_.ContainsKey('LiveId')) { $member.$Field = $LiveId }
        elseif ($_.ContainsKey('Field')) { $member.PSObject.Properties.Remove($Field) }

        $candidateStatusPath = $statusPath
        if ($PaddedField) {
            $candidateStatusPath = Join-Path $TestDrive 'profile-status-padded.json'
            $candidateStatus = Get-Content -Raw $statusPath | ConvertFrom-Json -DateKind String
            $member.$PaddedField = " $($member.$PaddedField) "
            if ($PaddedField -eq 'id') {
                $candidateStatus.pilotGroup.memberId = $member.id
                $candidateStatus.pilotDevice.entraObjectId = $member.id
            } else {
                $candidateStatus.pilotDevice.aadDeviceId = $member.deviceId
            }
            $candidateStatus | ConvertTo-Json -Depth 30 | Set-Content $candidateStatusPath
        }

        {
            switch ($Path) {
                'profiles' {
                    & (Join-Path $pilot 'scripts/Invoke-SantaIntuneProfiles.ps1') @target @publish -ExpectedGroupDisplayName $status.pilotGroup.displayName -Organization 'Example Corp'
                }
                'package' {
                    if ($Scenario -like '*uppercase*') {
                        $member.id = $member.id.ToUpperInvariant()
                        $member.deviceId = $member.deviceId.ToUpperInvariant()
                        $managedDevices.value[0].azureADDeviceId = $member.deviceId
                    }
                    & (Join-Path $pilot 'scripts/Invoke-SantaIntunePackage.ps1') @target @publish -ExpectedPilotGroupName $status.pilotGroup.displayName -ProfileStatusPath $candidateStatusPath -PackagePath (Join-Path $root 'package/vendor/santa-2026.8.pkg') -PackageVerificationReceiptPath (Join-Path $root 'package/verification/santa-2026.8.json')
                }
                'collector' {
                    & (Join-Path $pilot 'scripts/Get-SantaIntuneProfileStatus.ps1') @target -ReceiptPath $inputReceiptPath -OutputPath $outputPath
                }
            }
        } | Should -Throw $ErrorText

        $requests.Count | Should -Be $Calls
        $requests[-1] | Should -Match $StopAt
        if ($Path -eq 'package' -and $Calls -ge 3) {
            $registrationId = $status.pilotDevice.aadDeviceId
            $requests[2] | Should -BeExactly "https://graph.microsoft.com/beta/deviceManagement/managedDevices?`$filter=azureADDeviceId eq '$registrationId'&`$select=id,azureADDeviceId,deviceName,operatingSystem,serialNumber,managementState&`$top=2"
        }
        $requests | Should -Not -Contain 'https://graph.microsoft.com/next'
        Test-Path $outputPath | Should -BeFalse
    }

    Context 'Publisher assignment read-back' {
        BeforeEach {
            $publish.ReceiptPath = Join-Path $TestDrive "$(New-Guid).json"
            $pilotAssignment = [pscustomobject]@{
                id = 'assignment'; intent = 'required'
                target = [pscustomobject]@{
                    '@odata.type' = '#microsoft.graph.groupAssignmentTarget'
                    groupId = $status.pilotGroup.id
                    deviceAndAppManagementAssignmentFilterId = $null
                    deviceAndAppManagementAssignmentFilterType = 'none'
                }
            }
            $page = [pscustomobject]@{ value = @($pilotAssignment) }
        }

        It 'checks profile <Stage> for <Scenario>' -ForEach @(
            @{ Stage = 'preflight'; Scenario = 'null continuation' }
            @{ Stage = 'preflight'; Scenario = 'scalar assignment' }
            @{ Stage = 'final'; Scenario = 'continuation' }
            @{ Stage = 'final'; Scenario = 'false continuation' }
            @{ Stage = 'final'; Scenario = 'contradictory count' }
            @{ Stage = 'final'; Scenario = 'complete page' }
        ) {
            $member | Add-Member NoteProperty operatingSystemVersion '26.0'
            $profile = [pscustomobject]@{
                '@odata.type' = '#microsoft.graph.macOSCustomConfiguration'; id = 'profile'
                description = $status.profiles[0].description; displayName = $status.profiles[0].displayName
            }
            switch ($Scenario) {
                'null continuation' { $page | Add-Member NoteProperty '@odata.nextLink' $null }
                'false continuation' { $page | Add-Member NoteProperty '@odata.nextLink' $false }
                'continuation' { $page | Add-Member NoteProperty '@odata.nextLink' 'https://graph.microsoft.com/next' }
                'scalar assignment' { $page.value = $pilotAssignment }
                'contradictory count' { $page | Add-Member NoteProperty '@odata.count' 2 }
                'complete page' { $page | Add-Member NoteProperty '@odata.count' 1 }
            }
            $inventory = [pscustomobject]@{ value = @() }
            if ($Stage -eq 'preflight') { $inventory.value = @($profile) }
            $publisherGraph = {
                param($Method, $Uri)
                switch -Regex ("$Method $Uri") {
                    '^GET .*/deviceConfigurations\?' { return $inventory }
                    '^GET .*/deviceConfigurations/profile$' { return $profile }
                    '^POST .*/deviceConfigurations$' { return $profile }
                    '^POST .*/profile/assign$' { return }
                    '^GET .*/profile/assignments$' { return $page }
                    default { throw "Unexpected request $Method $Uri" }
                }
            }
            $run = { & (Join-Path $pilot 'scripts/Invoke-SantaIntuneProfiles.ps1') @target @publish -ExpectedGroupDisplayName $status.pilotGroup.displayName }
            if ($Scenario -eq 'complete page') {
                (& $run | ConvertFrom-Json).profiles.Count | Should -Be 5
            } else {
                { & $run } | Should -Throw '*Assignment inventory*'
                $requests[-1] | Should -Match '/assignments$'
                Test-Path $publish.ReceiptPath | Should -BeFalse
            }
        }

        It 'creates five group-scoped profiles with no membership read or assignment' {
            $writes = [System.Collections.Generic.List[object]]::new()
            $publisherGraph = {
                param($Method, $Uri, $Body)
                switch -Regex ("$Method $Uri") {
                    '^GET .*/deviceConfigurations\?' { return [pscustomobject]@{ value = @() } }
                    '^POST .*/deviceConfigurations$' {
                        $profile = ConvertFrom-Json $Body
                        $writes.Add($profile)
                        $profile | Add-Member NoteProperty id ([guid]::NewGuid().ToString('D'))
                        return $profile
                    }
                    '^GET .*/assignments$' { return [pscustomobject]@{ value = @() } }
                    default { throw "Unexpected staging request $Method $Uri" }
                }
            }
            $receipt = & (Join-Path $pilot 'scripts/Invoke-SantaIntuneProfiles.ps1') @target @publish -ExpectedGroupDisplayName $status.pilotGroup.displayName -StageOnly | ConvertFrom-Json
            $receipt.profiles.Count | Should -Be 5
            $writes.Count | Should -Be 5
            foreach ($profile in $receipt.profiles) {
                $profile.displayName.EndsWith("[$($status.pilotGroup.id)]") | Should -BeTrue
                $profile.assignmentGroupId | Should -BeNullOrEmpty
            }
            ($requests -join ' ') | Should -Not -Match '/members|/assign(?: |$)'
        }

        It 'staged profile deploy stops without a write for <Scenario>' -ForEach @(
            @{ Scenario = 'missing profile'; Failure = '*missing, replaced, or modified*' }
            @{ Scenario = 'wrong staged group'; Failure = '*stage receipt does not match*' }
            @{ Scenario = 'changed membership'; Failure = '*exact macOS device*' }
            @{ Scenario = 'injected assignment'; Failure = '*assignments changed*' }
        ) {
            $publisher = Join-Path $pilot 'scripts/Invoke-SantaIntuneProfiles.ps1'
            $preview = & $publisher @target -PilotGroupId $publish.PilotGroupId -ExpectedGroupDisplayName $status.pilotGroup.displayName -StageOnly | ConvertFrom-Json
            $suffix = " [$($status.pilotGroup.id)]"
            $records = @()
            $all = @(
                foreach ($profile in $preview.profiles) {
                    $id = [guid]::NewGuid().ToString('D')
                    $records += @{id=$profile.id; objectId=$id; displayName=$profile.displayName; action='create'; assignmentGroupId=$null}
                    [pscustomobject]@{
                        id=$id; displayName=$profile.displayName; description="[azd-santa:$($status.release):$($profile.id)]$suffix Template-owned Intune profile."
                        '@odata.type'='#microsoft.graph.macOSCustomConfiguration'; payloadName=$profile.fileName; payloadFileName=$profile.fileName
                        payload=[Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $pilot "out/intune-profiles/$($profile.fileName)")))
                    }
                }
            )
            $stagedPath = Join-Path $TestDrive 'stage-profiles.json'
            $groupId = if ($Scenario -eq 'wrong staged group') { [guid]::NewGuid().ToString('D') } else { $status.pilotGroup.id }
            @{
                schemaVersion='1.0'; tenantId=$status.tenantId; account=$status.account; release=$status.release; profiles=$records
                pilotGroup=@{id=$groupId; displayName=$status.pilotGroup.displayName; deviceName=$status.pilotDevice.deviceName; staged=$true}
            } | ConvertTo-Json -Depth 12 | Set-Content $stagedPath
            $state = @{ assignmentReads=0; writes=0 }
            $publisherGraph = {
                param($Method, $Uri, $Body)
                if ($Method -ne 'GET') { $state.writes++; throw "Unexpected write $Uri" }
                switch -Regex ($Uri) {
                    '/deviceConfigurations\?' {
                        $inventory = if ($Scenario -eq 'missing profile') { @($all | Select-Object -First 4) } else { $all }
                        return [pscustomobject]@{value=$inventory}
                    }
                    '/assignments$' {
                        $state.assignmentReads++
                        if ($Scenario -eq 'changed membership' -and $state.assignmentReads -eq 5) { $member.displayName = 'Unexpected Mac' }
                        if ($Scenario -eq 'injected assignment' -and $state.assignmentReads -gt 5) {
                            return [pscustomobject]@{value=@([pscustomobject]@{target=[pscustomobject]@{
                                '@odata.type'='#microsoft.graph.groupAssignmentTarget'; groupId=[guid]::NewGuid().ToString('D')
                            }})}
                        }
                        return [pscustomobject]@{value=@()}
                    }
                    '/deviceConfigurations/([^/]+)$' { return $all | Where-Object id -EQ $Matches[1] }
                    default { throw "Unexpected profile read $Uri" }
                }
            }
            { & $publisher @target @publish -ExpectedGroupDisplayName $status.pilotGroup.displayName -GroupScoped -StagedReceiptPath $stagedPath } | Should -Throw $Failure
            $state.writes | Should -Be 0
            Test-Path $publish.ReceiptPath | Should -BeFalse
        }

        Context 'Package publisher' {
            BeforeAll {
                # Small, isolated test package with a matching test lock and receipt.
                $sandbox = Join-Path $TestDrive 'package-pilot'
                Copy-Item -LiteralPath $pilot -Destination $sandbox -Recurse
                $testLockPath = Join-Path $sandbox 'package/santa.lock.json'
                $testLock = Get-Content -Raw $testLockPath | ConvertFrom-Json
                $testReceipt = Get-Content -Raw (Join-Path $root 'package/verification/santa-2026.8.json') | ConvertFrom-Json
                $testBytes = [Text.Encoding]::UTF8.GetBytes('pinned test package')
                $testDigest = [Security.Cryptography.SHA256]::HashData($testBytes)
                $testReceipt.package.size = $testLock.package.size = $testBytes.Length
                $testReceipt.package.sha256 = $testLock.package.sha256 = [Convert]::ToHexString($testDigest).ToLowerInvariant()
                $testReceipt.checks.sha256.outputSha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData(
                    [Text.Encoding]::UTF8.GetBytes($testLock.package.sha256))).ToLowerInvariant()
                $testReceiptPath = Join-Path $sandbox 'verification.json'
                $testLock | ConvertTo-Json -Depth 10 | Set-Content $testLockPath
                $testReceipt | ConvertTo-Json -Depth 10 | Set-Content $testReceiptPath
                function Invoke-WebRequest {
                    param($Method, $Uri, $Body, $Headers, $ContentType)
                    if ($Method -ne 'PUT' -or $Uri -notlike 'https://storage.invalid/*') { throw 'Unexpected storage request' }
                    if ($Body -is [byte[]]) { $capture.block = $Body }
                }
            }

            It 'reuses the staged pilot across pending deploy and one ready rerun' {
                Copy-Item (Join-Path $root 'scripts/Post-Provision.ps1') (Join-Path $sandbox 'scripts')
                $verificationDir = New-Item -ItemType Directory (Join-Path $sandbox 'package/verification')
                Copy-Item $testReceiptPath (Join-Path $verificationDir "santa-$($testLock.release.tag).json")
                $vendorDir = New-Item -ItemType Directory (Join-Path $sandbox 'package/vendor')
                [IO.File]::WriteAllBytes((Join-Path $vendorDir $testLock.package.assetName), $testBytes)
                $member | Add-Member NoteProperty operatingSystemVersion $status.pilotDevice.osVersion
                function azd { throw 'Unexpected azd call' }
                function Connect-MgGraph { throw 'Unexpected authentication' }
                function Invoke-WebRequest { throw 'Unexpected package upload' }

                $statusFixture = $status
                $groupId = $status.pilotGroup.id
                $stagedApp = [pscustomobject]@{
                    id = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
                    '@odata.type' = '#microsoft.graph.macOSPkgApp'
                    owner = 'azd-santa'
                    displayName = "Santa $($testLock.release.tag) (azd-santa pilot) [$groupId]"
                    notes = "azd-santa; release=$($testLock.release.tag); sha256=$($testLock.package.sha256); group=$groupId"
                    primaryBundleId = $testLock.package.bundleIdentifier
                    primaryBundleVersion = $testLock.package.bundleShortVersion
                    committedContentVersion = '1'
                    publishingState = 'published'
                    isAssigned = $false
                }
                $committedFile = [pscustomobject]@{ id = 'file'; name = $testLock.package.assetName; size = $testBytes.Length; uploadState = 'commitFileSuccess' }
                $remoteProfiles = @{}
                $profileAssignments = @{}
                $appAssignments = [System.Collections.Generic.List[object]]::new()
                $graphWrites = [System.Collections.Generic.List[string]]::new()
                $publisherGraph = {
                    param($Method, $Uri, $Body)
                    if ($Method -ne 'GET') { $graphWrites.Add("$Method $Uri") }
                    switch -Regex ("$Method $Uri") {
                        '^GET .*/deviceConfigurations\?' { return [pscustomobject]@{ value = @($remoteProfiles.Values) } }
                        '^POST .*/deviceConfigurations$' {
                            $profile = ConvertFrom-Json $Body
                            $fixture = $statusFixture.profiles | Where-Object { $profile.displayName -ceq "$($_.displayName) [$groupId]" }
                            $profile | Add-Member NoteProperty id $fixture.objectId
                            $profile | Add-Member NoteProperty lastModifiedDateTime $fixture.lastModifiedDateTime
                            $remoteProfiles[$profile.id] = $profile
                            return $profile
                        }
                        '^GET .*/deviceConfigurations/([^/?]+)(?:\?|$)' { return $remoteProfiles[$Matches[1]] }
                        '^POST .*/deviceConfigurations/([^/]+)/assign$' {
                            $profileAssignments[$Matches[1]] = (ConvertFrom-Json $Body).assignments
                            return
                        }
                        '^GET .*/deviceConfigurations/([^/]+)/assignments(?:\?|$)' {
                            return [pscustomobject]@{ value = $profileAssignments[$Matches[1]] ?? @() }
                        }
                        '^GET .*/deviceConfigurations/([^/]+)/(deviceStatusOverview|deviceStatuses)' {
                            $objectId = $Matches[1]
                            $fixture = $statusFixture.profiles | Where-Object objectId -EQ $objectId
                            if ($Uri -like '*/deviceStatusOverview') {
                                if ($ready -or -not $fixture.required) { return $fixture.overview }
                                return [pscustomobject]@{ successCount = 0; pendingCount = 1; errorCount = 0; failedCount = 0; notApplicableCount = 0 }
                            }
                            if ($ready) { return [pscustomobject]@{ value = $fixture.deviceStatuses } }
                            return [pscustomobject]@{ value = @() }
                        }
                        '^GET .*/mobileApps\?' { return [pscustomobject]@{ value = @($stagedApp) } }
                        "^GET .*/mobileApps/$($stagedApp.id)$" { return $stagedApp }
                        "^GET .*/mobileApps/$($stagedApp.id)/.*/contentVersions/1/files$" { return [pscustomobject]@{ value = @($committedFile) } }
                        "^GET .*/mobileApps/$($stagedApp.id)/assignments$" { return [pscustomobject]@{ value = $appAssignments.ToArray() } }
                        "^POST .*/mobileApps/$($stagedApp.id)/assignments$" {
                            $assignment = ConvertFrom-Json $Body
                            $assignment | Add-Member NoteProperty id 'assignment'
                            $appAssignments.Add($assignment)
                            $stagedApp.isAssigned = $true
                            return $assignment
                        }
                        default { throw "Unexpected request $Method $Uri" }
                    }
                }
                $settings = @{
                    AZD_SANTA_PILOT_PHASE = 'stage'
                    AZURE_TENANT_ID = $status.tenantId
                    AZURE_ENV_NAME = 'rehearsal'
                    AZD_SANTA_PILOT_GROUP_ID = $groupId
                    AZD_SANTA_PILOT_GROUP_NAME = $status.pilotGroup.displayName
                    AZD_SANTA_INTUNE_DEVICE_NAME = $status.pilotDevice.deviceName
                    AZD_SANTA_INTUNE_ACCOUNT = $status.account
                    AZD_SANTA_ORGANIZATION = 'Fixture'
                    AZD_SANTA_DEPLOY_INTUNE_PROFILES = 'false'
                    AZD_SANTA_DEPLOY_INTUNE_PACKAGE = 'false'
                    AZD_SANTA_DEPLOY_INTUNE_HEALTH_SCRIPT = 'false'
                    AZD_SANTA_PUBLISH_LIVE_RESPONSE_LIBRARY = 'false'
                    AZD_SANTA_RUN_LIVE_RESPONSE_HEALTH = 'false'
                    AZD_SANTA_ALLOW_PROFILE_UPDATE = 'false'
                }
                $saved = @{}
                $hook = Join-Path $sandbox 'scripts/Post-Provision.ps1'
                $receipts = Join-Path $sandbox '.azure/rehearsal'
                $appReceiptPath = Join-Path $receipts 'santa-intune-package-receipt.json'
                $profileStatusPath = Join-Path $receipts 'santa-intune-profile-status.json'
                try {
                    foreach ($key in $settings.Keys) {
                        $saved[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
                        [Environment]::SetEnvironmentVariable($key, $settings[$key], 'Process')
                    }
                    $ready = $false
                    & $hook -UseExistingSession | Out-Null
                    $stageApp = Get-Content -Raw (Join-Path $receipts 'santa-intune-package-stage.json') | ConvertFrom-Json
                    $stageApp.action | Should -BeExactly 'verified-unassigned'
                    $stageApp.app.id | Should -BeExactly $stagedApp.id
                    $stageApp.assignment | Should -BeNullOrEmpty
                    $remoteProfiles.Count | Should -Be 5
                    $profileAssignments.Count | Should -Be 0
                    $appAssignments.Count | Should -Be 0
                    $graphWrites.Count | Should -Be 5
                    $graphWrites.Clear()

                    $env:AZD_SANTA_PILOT_PHASE = 'deploy'
                    & $hook -UseExistingSession -WarningAction SilentlyContinue | Out-Null
                    (Get-Content -Raw $profileStatusPath | ConvertFrom-Json).summary.deliveryReadiness | Should -BeFalse
                    $profileAssignments.Count | Should -Be 5
                    $appAssignments.Count | Should -Be 0
                    Test-Path $appReceiptPath | Should -BeFalse
                    $graphWrites.Count | Should -Be 5
                    $graphWrites.Clear()

                    $ready = $true
                    $deviceStates.value = $status.pilotDevice.configurationStates
                    & $hook -UseExistingSession | Out-Null
                    (Get-Content -Raw $profileStatusPath | ConvertFrom-Json).summary.deliveryReadiness | Should -BeTrue
                    $graphWrites.Count | Should -Be 1
                    $graphWrites[0] | Should -BeExactly "POST https://graph.microsoft.com/beta/deviceAppManagement/mobileApps/$($stageApp.app.id)/assignments"
                    $appAssignments.Count | Should -Be 1
                    $appAssignments[0].intent | Should -BeExactly 'required'
                    $appAssignments[0].target.'@odata.type' | Should -BeExactly '#microsoft.graph.groupAssignmentTarget'
                    $appAssignments[0].target.groupId | Should -BeExactly $groupId
                    $receipt = Get-Content -Raw $appReceiptPath | ConvertFrom-Json
                    $receipt.action | Should -BeExactly 'assigned-staged'
                    $receipt.assignment.memberId | Should -BeExactly $member.id
                } finally {
                    foreach ($key in $saved.Keys) { [Environment]::SetEnvironmentVariable($key, $saved[$key], 'Process') }
                }
            }

            It 'checks <Stage> package for <Scenario>' -ForEach @(
                @{ Stage = 'published'; Scenario = 'null continuation' }
                @{ Stage = 'published'; Scenario = 'scalar assignment' }
                @{ Stage = 'published'; Scenario = 'array intent'; Failure = '*exact required pilot state*' }
                @{ Stage = 'published'; Scenario = 'array group'; Failure = '*exact required pilot state*' }
                @{ Stage = 'published'; Scenario = 'empty filter array'; Failure = '*exact required pilot state*' }
                @{ Stage = 'published'; Scenario = 'invalid target type'; Failure = '*exact required pilot state*' }
                @{ Stage = 'published'; Scenario = 'valid'; Action = 'verified-existing' }
                @{ Stage = 'uncommitted'; Scenario = 'false continuation' }
                @{ Stage = 'uncommitted'; Scenario = 'missing value' }
                @{ Stage = 'uncommitted'; Scenario = 'contradictory count' }
                @{ Stage = 'uncommitted'; Scenario = 'valid'; Action = 'uploaded' }
                @{ Stage = 'new'; Scenario = 'continuation' }
                @{ Stage = 'new'; Scenario = 'string count' }
                @{ Stage = 'new'; Scenario = 'valid'; Action = 'uploaded' }
                @{ Stage = 'new'; Scenario = 'stage'; Action = 'staged-unassigned' }
                @{ Stage = 'published'; Scenario = 'stage'; Action = 'verified-unassigned' }
                @{ Stage = 'published'; Scenario = 'stage-existing-session'; Action = 'verified-unassigned' }
                @{ Stage = 'published'; Scenario = 'attach'; Action = 'assigned-staged' }
                @{ Stage = 'published'; Scenario = 'attach from receipt ID'; Action = 'assigned-staged' }
                @{ Stage = 'published'; Scenario = 'wrong staged group'; Failure = '*stage receipt does not match*' }
                @{ Stage = 'published'; Scenario = 'missing staged app'; Failure = '*exact staged Intune app is missing*' }
                @{ Stage = 'published'; Scenario = 'changed membership'; Failure = '*not the exact one-device*' }
                @{ Stage = 'published'; Scenario = 'verify'; Action = 'verified-read-only' }
                @{ Stage = 'uncommitted'; Scenario = 'interrupted stage'; Failure = '*already has a content file*' }
                @{ Stage = 'new'; Scenario = 'replaced bytes'; Failure = '*no longer match the release lock*' }
            ) {
                $capture = @{}
                $pkg = Join-Path $sandbox 'local-copy.pkg'
                [IO.File]::WriteAllBytes($pkg, $testBytes)
                $ownedApp = [pscustomobject]@{
                    id = 'app'; '@odata.type' = '#microsoft.graph.macOSPkgApp'; owner = 'azd-santa'
                    displayName = "Santa $($testLock.release.tag) (azd-santa pilot)"
                    notes = "azd-santa; release=$($testLock.release.tag); sha256=$($testLock.package.sha256)"
                    primaryBundleId = $testLock.package.bundleIdentifier; primaryBundleVersion = $testLock.package.bundleShortVersion
                    committedContentVersion = '1'; publishingState = 'published'; isAssigned = $false
                }
                $staging = $Scenario -in @('stage','stage-existing-session','interrupted stage')
                $verify = $Scenario -eq 'verify'
                $deploy = $Scenario -in @('attach','attach from receipt ID','wrong staged group','missing staged app','changed membership')
                $scoped = $staging -or $deploy -or $verify
                $stagedPath = Join-Path $TestDrive 'stage-app.json'
                if ($scoped) {
                    $ownedApp.id = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
                    $ownedApp.displayName += " [$($status.pilotGroup.id)]"
                    $ownedApp.notes += "; group=$($status.pilotGroup.id)"
                    $page.value = @()
                }
                if ($deploy -or $verify) {
                    $groupId = if ($Scenario -eq 'wrong staged group') { [guid]::NewGuid().ToString('D') } else { $status.pilotGroup.id }
                    @{
                        schemaVersion='1.0'; tenantId=$status.tenantId; account=$status.account; action='staged-unassigned'
                        intendedGroup=@{id=$groupId; displayName=$status.pilotGroup.displayName; deviceName=$status.pilotDevice.deviceName}
                        package=@{sha256=$testLock.package.sha256; release=$testLock.release.tag}; app=@{id=$ownedApp.id; committedContentVersion='1'; contentFileId='file'}
                    } | ConvertTo-Json -Depth 8 | Set-Content $stagedPath
                }
                if ($deploy) {
                    $scopedStatus = $status | ConvertTo-Json -Depth 30 | ConvertFrom-Json -DateKind String
                    foreach ($profile in $scopedStatus.profiles) {
                        $suffix = " [$($status.pilotGroup.id)]"
                        $profile.displayName += $suffix
                        $profile.description = $profile.description.Replace('] Template-owned', "]$suffix Template-owned")
                    }
                    $scopedStatus | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $statusPath
                }
                $uploaded = [pscustomobject]@{ id = 'file'; name = $testLock.package.assetName; size = $testBytes.Length; uploadState = 'commitFileSuccess' }
                if ($Stage -eq 'uncommitted') {
                    $ownedApp.committedContentVersion = $null
                    $page.value = @()
                }
                switch ($Scenario) {
                    'null continuation' { $page | Add-Member NoteProperty '@odata.nextLink' $null }
                    'false continuation' { $page | Add-Member NoteProperty '@odata.nextLink' $false }
                    'continuation' { $page | Add-Member NoteProperty '@odata.nextLink' 'https://graph.microsoft.com/next' }
                    'missing value' { $page.PSObject.Properties.Remove('value') }
                    'scalar assignment' { $page.value = $pilotAssignment }
                    'array intent' { $pilotAssignment.intent = @('required') }
                    'array group' { $pilotAssignment.target.groupId = @($status.pilotGroup.id) }
                    'empty filter array' { $pilotAssignment.target.deviceAndAppManagementAssignmentFilterId = @() }
                    'invalid target type' { $pilotAssignment.target.'@odata.type' += [char]0x00ad }
                    'contradictory count' { $page | Add-Member NoteProperty '@odata.count' 1 }
                    'string count' { $page | Add-Member NoteProperty '@odata.count' '1' }
                    'valid' { $page | Add-Member NoteProperty '@odata.count' ([long]$page.value.Count) }
                }
                $publisherGraph = {
                    param($Method, $Uri, $Body)
                    switch -Regex ("$Method $Uri") {
                        '^GET .*/mobileApps\?' {
                            if ($Scenario -eq 'replaced bytes') { [IO.File]::WriteAllText($pkg, 'forged test package') }
                            if ($Stage -eq 'new' -or $Scenario -in @('missing staged app','attach from receipt ID')) { return [pscustomobject]@{ value = @() } }
                            return [pscustomobject]@{ value = @($ownedApp) }
                        }
                        '^POST .*/mobileApps$' { $capture.app = ConvertFrom-Json $Body; return $ownedApp }
                        '^GET .*/mobileApps/(?:app|aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa)$' {
                            if ($Scenario -eq 'changed membership') { $members.value = @() }
                            if ($Scenario -eq 'missing staged app') { return $null }
                            return $ownedApp
                        }
                        '^GET .*/contentVersions$' {
                            if ($Scenario -eq 'interrupted stage') { return [pscustomobject]@{ value = @([pscustomobject]@{id='1'}) } }
                            return [pscustomobject]@{ value = @() }
                        }
                        '^POST .*/contentVersions$' {
                            return [pscustomobject]@{ id = '1' }
                        }
                        '^GET .*/1/files$' { return [pscustomobject]@{ value = @($uploaded) } }
                        '^POST .*/1/files$' { $capture.file = ConvertFrom-Json $Body; return $uploaded }
                        '^GET .*/files/file$' {
                            if ($capture.commit) { return $uploaded }
                            return [pscustomobject]@{ uploadState = 'azureStorageUriRequestSuccess'; azureStorageUri = 'https://storage.invalid/?test=1' }
                        }
                        '^POST .*/file/commit$' { $capture.commit = (ConvertFrom-Json $Body).fileEncryptionInfo; return }
                        '^PATCH .*/mobileApps/(?:app|aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa)$' { $ownedApp.committedContentVersion = '1'; return }
                        '^POST .*/(?:app|aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa)/assignments$' { $capture.assigned = $true; return }
                        '^GET .*/(?:app|aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa)/assignments$' {
                            if (($Stage -eq 'uncommitted' -or $Scenario -in @('attach','attach from receipt ID')) -and $capture.assigned) { return [pscustomobject]@{ value = @($pilotAssignment) } }
                            return $page
                        }
                        default { throw "Unexpected request $Method $Uri" }
                    }
                }
                $run = {
                    & (Join-Path $sandbox 'scripts/Invoke-SantaIntunePackage.ps1') @target @publish -ExpectedPilotGroupName $status.pilotGroup.displayName `
                        -ProfileStatusPath $statusPath -PackagePath './local-copy.pkg' -PackageVerificationReceiptPath $testReceiptPath `
                        -StageOnly:$staging -GroupScoped:($deploy -or $verify) -VerifyStaged:$verify -StagedReceiptPath $stagedPath `
                        -UseExistingSession:($Scenario -eq 'stage-existing-session')
                }
                Push-Location $sandbox
                try {
                    if ($scoped) {
                        if (-not $Action) {
                            { & $run } | Should -Throw $Failure
                            $capture.assigned | Should -BeNullOrEmpty
                            $capture.commit | Should -BeNullOrEmpty
                            Test-Path $publish.ReceiptPath | Should -BeFalse
                            return
                        }
                        if ($verify) {
                            & $run
                            $authScopes[0] | Should -BeExactly 'DeviceManagementApps.ReadWrite.All|Group.Read.All'
                            $capture.assigned | Should -BeNullOrEmpty
                            $capture.commit | Should -BeNullOrEmpty
                            Test-Path $publish.ReceiptPath | Should -BeFalse
                            return
                        }
                        $receipt = & $run | ConvertFrom-Json
                        $receipt.action | Should -Be $Action
                        if ($staging) {
                            if ($Scenario -eq 'stage-existing-session') { $authScopes.Count | Should -Be 0 }
                            else { $authScopes[0] | Should -BeExactly 'DeviceManagementApps.ReadWrite.All|Group.Read.All' }
                            $receipt.assignment | Should -BeNullOrEmpty
                            $capture.assigned | Should -BeNullOrEmpty
                            ($requests -join ' ') | Should -Not -Match '/members|/managedDevices'
                            if ($Stage -eq 'new') { $capture.commit | Should -Not -BeNullOrEmpty }
                        } else {
                            $receipt.assignment.groupId | Should -Be $status.pilotGroup.id
                            $capture.commit | Should -BeNullOrEmpty
                        }
                        return
                    }
                    if (-not $Action) {
                        { & $run } | Should -Throw ($Failure ?? '*Assignment inventory*')
                        Test-Path $publish.ReceiptPath | Should -BeFalse
                        if ($Stage -ne 'new') { $requests[-1] | Should -Match '/assignments$' }
                        if ($Scenario -eq 'replaced bytes') {
                            $requests[-1] | Should -Match '/mobileApps\?'
                            $capture.Count | Should -Be 0
                        }
                        return
                    }
                    (& $run | ConvertFrom-Json).action | Should -BeExactly $Action
                    if ($Action -eq 'uploaded') {
                        if ($Stage -eq 'new') { $capture.app.fileName | Should -BeExactly $testLock.package.assetName }
                        $capture.file.name | Should -BeExactly $testLock.package.assetName
                        $capture.file.size | Should -Be $testBytes.Length
                        $capture.file.sizeEncrypted | Should -Be $capture.block.Length
                        $capture.commit.fileDigest | Should -BeExactly ([Convert]::ToBase64String($testDigest))
                        $aes = [Security.Cryptography.Aes]::Create()
                        try {
                            $aes.Key = [Convert]::FromBase64String($capture.commit.encryptionKey)
                            $iv = [Convert]::FromBase64String($capture.commit.initializationVector)
                            # Intune prepends a 32-byte MAC and 16-byte IV.
                            $aes.DecryptCbc([byte[]]$capture.block[48..($capture.block.Length - 1)], $iv) | Should -Be $testBytes
                        } finally { $aes.Dispose() }
                    }
                } finally { Pop-Location }
            }
        }
    }
}

Describe 'azd group pilot phases' {
    It 'dispatches <Scenario> with the expected assignment boundary' -ForEach @(
        @{ Scenario = 'overlapping rollout'; Phase = 'stage'; Ready = $false; Expected = '' }
        @{ Scenario = 'stage'; Phase = 'stage'; Ready = $false; Expected = 'profiles:stage,package:stage' }
        @{ Scenario = 'existing stage without a session'; Phase = 'stage'; Ready = $false; Expected = ''; Existing = $true; Refuse = $true }
        @{ Scenario = 'existing stage lacks app scope'; Phase = 'stage'; Ready = $false; Expected = ''; Existing = $true; Refuse = $true }
        @{ Scenario = 'existing stage'; Phase = 'stage'; Ready = $false; Expected = 'profiles:stage,package:stage'; Existing = $true }
        @{ Scenario = 'existing deploy lacks status scopes'; Phase = 'deploy'; Ready = $false; Expected = ''; Existing = $true; Refuse = $true }
        @{ Scenario = 'existing deploy'; Phase = 'deploy'; Ready = $true; Expected = 'package:verify,profiles:deploy,status:read,package:deploy'; Existing = $true }
        @{ Scenario = 'deployment awaiting profile status'; Phase = 'deploy'; Ready = $false; Expected = 'package:verify,profiles:deploy,status:read' }
        @{ Scenario = 'deployment with profile readiness'; Phase = 'deploy'; Ready = $true; Expected = 'package:verify,profiles:deploy,status:read,package:deploy' }
    ) {
        $hookRoot = Join-Path $TestDrive 'hook'
        $hooks = Join-Path $hookRoot 'scripts'
        New-Item -ItemType Directory $hooks,(Join-Path $hookRoot 'package') -Force | Out-Null
        $repo = Split-Path -Parent $PSScriptRoot
        Copy-Item (Join-Path $repo 'scripts/Post-Provision.ps1') $hooks
        Copy-Item (Join-Path $repo 'package/santa.lock.json') (Join-Path $hookRoot 'package')
        @'
[CmdletBinding(SupportsShouldProcess)]
param($TenantId,$PilotGroupId,$ExpectedGroupDisplayName,$ExpectedDeviceName,$ExpectedAccount,$Organization,
    $ReceiptPath,$StagedReceiptPath,[switch]$StageOnly,[switch]$GroupScoped,[switch]$AllowProfileUpdate,[switch]$Apply)
if (-not $Apply -or ($StageOnly -eq $GroupScoped)) { throw 'Incorrect profile invocation.' }
$trace.Add($(if ($StageOnly) { 'profiles:stage' } else { 'profiles:deploy' }))
'@ | Set-Content (Join-Path $hooks 'Invoke-SantaIntuneProfiles.ps1')
        @'
[CmdletBinding(SupportsShouldProcess)]
param($TenantId,$PilotGroupId,$ExpectedPilotGroupName,$ExpectedDeviceName,$ExpectedAccount,$ReceiptPath,
    $PackagePath,$PackageVerificationReceiptPath,$ProfileStatusPath,$StagedReceiptPath,[switch]$StageOnly,[switch]$GroupScoped,[switch]$VerifyStaged,[switch]$UseExistingSession,[switch]$Apply)
if (-not $Apply -or ($StageOnly -eq $GroupScoped)) { throw 'Incorrect package invocation.' }
if ([bool]$UseExistingSession -ne [bool]$Existing) { throw 'Incorrect package session mode.' }
$trace.Add($(if ($StageOnly) { 'package:stage' } elseif ($VerifyStaged) { 'package:verify' } else { 'package:deploy' }))
'@ | Set-Content (Join-Path $hooks 'Invoke-SantaIntunePackage.ps1')
        @'
param($TenantId,$ExpectedAccount,$ExpectedDeviceName,$ReceiptPath,$OutputPath,[switch]$GroupScoped)
if (-not $GroupScoped) { throw 'Incorrect status invocation.' }
$trace.Add('status:read')
[pscustomobject]@{ summary = [pscustomobject]@{ deliveryReadiness = $ready } }
'@ | Set-Content (Join-Path $hooks 'Get-SantaIntuneProfileStatus.ps1')
        function azd { return 'null' }
        function Get-MgContext {
            [CmdletBinding()]
            param()
            if ($Scenario -eq 'existing stage without a session') { return }
            $scopes = @('DeviceManagementConfiguration.ReadWrite.All', 'Group.Read.All')
            if ($Scenario -ne 'existing stage lacks app scope') { $scopes += 'DeviceManagementApps.ReadWrite.All' }
            if ($Scenario -eq 'existing deploy') {
                $scopes += @('DeviceManagementConfiguration.Read.All', 'DeviceManagementManagedDevices.Read.All', 'Device.Read.All')
            }
            [pscustomobject]@{
                TenantId = $settings.AZURE_TENANT_ID
                Account = $settings.AZD_SANTA_INTUNE_ACCOUNT
                Environment = 'Global'
                AuthType = 'UserProvidedAccessToken'
                Scopes = $scopes
            }
        }
        $trace = [System.Collections.Generic.List[string]]::new()
        $settings = @{
            AZD_SANTA_PILOT_PHASE = $Phase
            AZURE_TENANT_ID = '11111111-1111-4111-8111-111111111111'
            AZURE_ENV_NAME = 'test'
            AZD_SANTA_PILOT_GROUP_ID = '22222222-2222-4222-8222-222222222222'
            AZD_SANTA_PILOT_GROUP_NAME = 'Santa fixtures'
            AZD_SANTA_INTUNE_DEVICE_NAME = 'santa'
            AZD_SANTA_INTUNE_ACCOUNT = 'fixture@example.invalid'
            AZD_SANTA_ORGANIZATION = 'Fixture'
            AZD_SANTA_DEPLOY_INTUNE_PROFILES = 'false'
            AZD_SANTA_DEPLOY_INTUNE_PACKAGE = 'false'
            AZD_SANTA_DEPLOY_INTUNE_HEALTH_SCRIPT = 'false'
            AZD_SANTA_PUBLISH_LIVE_RESPONSE_LIBRARY = 'false'
            AZD_SANTA_RUN_LIVE_RESPONSE_HEALTH = 'false'
            AZD_SANTA_ALLOW_PROFILE_UPDATE = 'false'
        }
        $saved = @{}
        try {
            foreach ($key in $settings.Keys) {
                $saved[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
                [Environment]::SetEnvironmentVariable($key, $settings[$key], 'Process')
            }
            $hook = Join-Path $hooks 'Post-Provision.ps1'
            if ($Scenario -eq 'overlapping rollout') {
                $key = "azd-santa-$($settings.AZURE_TENANT_ID)-$($settings.AZD_SANTA_PILOT_GROUP_ID)"
                if ($IsWindows) { $key = 'Global\' + $key }
                $entered = [Threading.ManualResetEventSlim]::new()
                $release = [Threading.ManualResetEventSlim]::new()
                $holder = [PowerShell]::Create()
                $null = $holder.AddScript({
                    param($Key,$Entered,$Release)
                    $mutex = [Threading.Mutex]::new($false, $Key)
                    try {
                        if (-not $mutex.WaitOne(0)) { throw 'Fixture lock is already held.' }
                        try { $Entered.Set(); $null = $Release.Wait(15000) }
                        finally { $mutex.ReleaseMutex() }
                    } finally { $mutex.Dispose() }
                }).AddArgument($key).AddArgument($entered).AddArgument($release)
                $pending = $holder.BeginInvoke()
                try {
                    $entered.Wait(5000) | Should -BeTrue
                    { & $hook } | Should -Throw '*Another azd operation*'
                } finally {
                    $release.Set()
                    $null = $holder.EndInvoke($pending)
                    $holder.Dispose()
                    $entered.Dispose()
                    $release.Dispose()
                }
            } elseif ($Refuse) {
                { & $hook -UseExistingSession } | Should -Throw '*does not match the selected pilot*'
            } else {
                & $hook -UseExistingSession:([bool]$Existing) -WarningAction SilentlyContinue | Out-Null
            }
            ($trace -join ',') | Should -BeExactly $Expected
        } finally {
            foreach ($key in $saved.Keys) { [Environment]::SetEnvironmentVariable($key, $saved[$key], 'Process') }
        }
    }
}
