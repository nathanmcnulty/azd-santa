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
                Scopes = @('DeviceManagementConfiguration.ReadWrite.All', 'DeviceManagementConfiguration.Read.All',
                    'DeviceManagementManagedDevices.Read.All', 'Device.Read.All', 'Group.Read.All')
            }
        }
        function Connect-MgGraph {
            param($TenantId, $Scopes, $ContextScope, [switch] $NoWelcome)
            if ($ContextScope -ne 'Process') { throw 'Unexpected authentication' }
        }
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
                '/deviceConfigurationStates\?|/deviceConfigurations\?|/mobileApps\?' { throw 'Reached downstream inventory' }
                default { throw "Unexpected Graph URI $Uri" }
            }
        }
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
            value = @([pscustomobject]@{ id = $status.pilotDevice.managedDeviceId; deviceName = $member.displayName; operatingSystem = 'macOS' })
        }
        $target = @{ TenantId = $status.tenantId; ExpectedAccount = $status.account; ExpectedDeviceName = $member.displayName }
        $publish = @{ PilotGroupId = $status.pilotGroup.id; ReceiptPath = $outputPath; Apply = $true; Confirm = $false }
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
        @{ Path = 'package'; Scenario = 'complete target with uppercase live GUIDs'; StopAt = '/mobileApps\?'; Calls = 3; ErrorText = '*Reached downstream inventory*' }
        @{ Path = 'collector'; Scenario = 'group continuation'; Link = $null; StopAt = '/members\?'; Calls = 2; ErrorText = '*membership is incomplete*' }
        @{ Path = 'collector'; Scenario = 'managed-device continuation'; ManagedLink = 'https://graph.microsoft.com/next'; StopAt = '/managedDevices\?'; Calls = 4; ErrorText = '*managed-device lookup is incomplete*' }
        @{ Path = 'collector'; Scenario = 'complete target'; StopAt = '/deviceConfigurationStates\?'; Calls = 5; ErrorText = '*Reached downstream inventory*' }
    ) {
        if ($_.ContainsKey('Link')) { $members | Add-Member NoteProperty '@odata.nextLink' $Link }
        if ($_.ContainsKey('ManagedLink')) { $managedDevices | Add-Member NoteProperty '@odata.nextLink' $ManagedLink }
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
        $requests | Should -Not -Contain 'https://graph.microsoft.com/next'
        Test-Path $outputPath | Should -BeFalse
    }
}
