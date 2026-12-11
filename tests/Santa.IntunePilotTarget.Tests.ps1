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

        function Get-MgContext { throw 'Unmocked Graph context' }
        function Connect-MgGraph { throw 'Graph sign-in must not start' }
        $contextModule = Import-Module (Join-Path $pilot 'scripts/Santa.GraphReadContext.psm1') -Force -PassThru
        function Get-MgEnvironment {
            [pscustomobject]@{ Name = 'Global'; GraphEndpoint = 'https://graph.microsoft.com' }
        }
        function Invoke-MgGraphRequest {
            param($Method, $Uri, $OutputType, $Body, $ContentType)
            $requests.Add($Uri)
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

    AfterAll {
        if ($contextModule) { Remove-Module -ModuleInfo $contextModule -Force }
    }

    BeforeEach {
        $requests = [System.Collections.Generic.List[string]]::new()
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
        Mock Get-MgContext -ModuleName Santa.GraphReadContext {
            [pscustomobject]@{
                TenantId = $status.tenantId
                Account = $status.account
                Environment = 'Global'
                AuthType = 'Delegated'
                TokenCredentialType = 'InteractiveBrowser'
                ClientId = '14d82eec-204b-4c2f-b7e8-296a70dab67e'
                ContextScope = $expectedScope
                Scopes = @('DeviceManagementConfiguration.ReadWrite.All', 'DeviceManagementConfiguration.Read.All',
                    'DeviceManagementApps.ReadWrite.All', 'DeviceManagementManagedDevices.Read.All', 'Device.Read.All', 'Group.Read.All')
            }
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
        $expectedScope = if ($Path -eq 'package') { 'Process' } else { 'CurrentUser' }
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
}
