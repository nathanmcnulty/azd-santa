#Requires -Version 7.6
Describe 'Intune app status readback' {
    BeforeAll {
        $source = Split-Path -Parent $PSScriptRoot
        $fixture = Join-Path $TestDrive 'app-status'
        New-Item -ItemType Directory $fixture | Out-Null
        foreach ($directory in 'scripts','schemas','package') {
            if ($directory -eq 'package') {
                New-Item -ItemType Directory (Join-Path $fixture 'package') | Out-Null
                Copy-Item (Join-Path $source 'package/santa.lock.json') (Join-Path $fixture 'package')
            } else {
                Copy-Item (Join-Path $source $directory) -Destination $fixture -Recurse
            }
        }
        $scriptPath = Join-Path $fixture 'scripts/Get-SantaIntuneAppStatus.ps1'
        $stateFolder = Join-Path $fixture '.azure/app-status'
        New-Item -ItemType Directory $stateFolder -Force | Out-Null
        $profile = Get-Content (Join-Path $PSScriptRoot 'fixtures/intune/profile-status-success.json') -Raw | ConvertFrom-Json -DateKind String
        $profile | ConvertTo-Json -Depth 20 | Set-Content (Join-Path $stateFolder 'santa-intune-profile-status.json')
        $lock = Get-Content (Join-Path $source 'package/santa.lock.json') -Raw | ConvertFrom-Json
        $groupId = $profile.pilotGroup.id
        $appId = '88888888-8888-4888-8888-888888888888'
        $appName = "Santa $($lock.release.tag) (azd-santa pilot) [$groupId]"
        @{
            schemaVersion='1.0'; action='assigned-staged'; appliedAt=[DateTimeOffset]::UtcNow.ToString('o')
            tenantId=$profile.tenantId; account=$profile.account
            app=@{id=$appId;displayName=$appName;committedContentVersion='2'}
            package=@{sha256=$lock.package.sha256}
            assignment=@{id='assignment-id';intent='required';groupId=$groupId;groupDisplayName=$profile.pilotGroup.displayName
                memberId=$profile.pilotGroup.memberId;memberDisplayName=$profile.pilotDevice.deviceName}
        } | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $stateFolder 'santa-intune-package-receipt.json')
        $settings = @{TenantId=$profile.tenantId;ExpectedAccount=$profile.account;EnvironmentName='app-status'}
        function Get-MgContext {
            [pscustomobject]@{TenantId=$profile.tenantId;Account=$profile.account;Environment='Global';AuthType=$sessionAuthType
                Scopes=$sessionScopes}
        }
        function Invoke-MgGraphRequest {
            param($Method,$Uri,$Body,$ContentType,$OutputType)
            $calls.Add("$Method $Uri")
            if ($Method -eq 'POST') {
                $OutputType | Should -BeExactly 'HttpResponseMessage'
                $Uri | Should -Be 'https://graph.microsoft.com/v1.0/deviceManagement/reports/microsoft.graph.retrieveDeviceAppInstallationStatusReport'
                (ConvertFrom-Json $Body).filter | Should -BeExactly "(ApplicationId eq '$appId')"
                $response = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::OK)
                $response.Content = [Net.Http.StringContent]::new(($report | ConvertTo-Json -Depth 10 -Compress))
                if ($asyncOnly) {
                    $stream = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
                    $stream | Add-Member ScriptMethod Read { throw 'Synchronous read' } -Force
                    $response.Content | Add-Member ScriptMethod ReadAsStream { throw 'Synchronous stream access' } -Force
                }
                return $response
            }
            $OutputType | Should -BeExactly 'PSObject'
            $Method | Should -BeExactly 'GET'
            switch -Regex ($Uri) {
                '/groups/[^/?]+\?' {
                    return [pscustomobject]@{ id=$groupId;displayName=$profile.pilotGroup.displayName;securityEnabled=$liveSecurityEnabled;mailEnabled=$liveMailEnabled;groupTypes=@() }
                }
                '/members\?' {
                    return [pscustomobject]@{value=@([pscustomobject]@{'@odata.type'='#microsoft.graph.device';id=$profile.pilotDevice.entraObjectId
                        deviceId=$profile.pilotDevice.aadDeviceId;displayName=$profile.pilotDevice.deviceName;operatingSystem='macOS'})}
                }
                '/managedDevices/' {
                    return [pscustomobject]@{id=$profile.pilotDevice.managedDeviceId;deviceName=$profile.pilotDevice.deviceName;operatingSystem='macOS'
                        serialNumber=$liveSerial;azureADDeviceId=$profile.pilotDevice.aadDeviceId;managementState='managed'}
                }
                '/mobileApps/[^/]+$' {
                    return [pscustomobject]@{id=$appId;displayName=$appName;publishingState='published';committedContentVersion='2'
                        '@odata.type'='#microsoft.graph.macOSPkgApp';owner='azd-santa';primaryBundleId=$lock.package.bundleIdentifier
                        primaryBundleVersion=$lock.package.bundleShortVersion;notes="azd-santa; release=$($lock.release.tag); sha256=$($lock.package.sha256); group=$groupId"}
                }
                '/assignments$' {
                    return [pscustomobject]@{value=@([pscustomobject]@{id='assignment-id';intent='required'
                        target=[pscustomobject]@{'@odata.type'='#microsoft.graph.groupAssignmentTarget';groupId=$liveAssignmentGroup}})}
                }
                default { throw "Unexpected request $Uri" }
            }
        }
    }

    BeforeEach {
        $sessionAuthType = 'UserProvidedAccessToken'
        $sessionScopes = @('DeviceManagementApps.Read.All','DeviceManagementManagedDevices.Read.All','Device.Read.All','Group.Read.All')
        $asyncOnly = $false
        $calls = [Collections.Generic.List[string]]::new()
        $liveSecurityEnabled = $true
        $liveMailEnabled = $false
        $liveSerial = $profile.pilotDevice.serialNumber
        $liveAssignmentGroup = $groupId
        $row = @($appId,$profile.pilotDevice.managedDeviceId,$profile.pilotDevice.deviceName,1,'2026.8','2026-12-12T10:34:25')
        $report = @{ TotalRowCount=1; Values=,@($row); Schema=@(
            'ApplicationId','DeviceId','DeviceName','InstallState','AppVersion','LastModifiedDateTime' | ForEach-Object { @{Column=$_} }) }
    }

    It 'uses direct kit defaults only when the environment is omitted' {
        $direct = Join-Path $fixture '.azure/azd-santa'
        New-Item -ItemType Directory $direct -Force | Out-Null
        foreach ($file in 'intune-package-receipt.json','intune-profile-status.json') {
            Copy-Item (Join-Path $stateFolder "santa-$file") (Join-Path $direct $file)
        }
        $target = @{TenantId=$profile.tenantId;ExpectedAccount=$profile.account}
        { & $scriptPath @target -EnvironmentName azd-santa } | Should -Throw '*santa-intune-package-receipt.json*'
        $calls.Count | Should -Be 0
        $result = & $scriptPath @target
        $result.state | Should -BeExactly 'reported'
        $result.environment | Should -BeExactly 'azd-santa'
    }

    It 'reads an inline report when only asynchronous stream operations are available' {
        $asyncOnly = $true
        $result = & $scriptPath @settings
        $result.state | Should -BeExactly 'reported'
    }

    It 'reports the exact device row without changing provider time or claiming native health' {
        $result = & $scriptPath @settings
        $result.state | Should -BeExactly 'reported'
        $result.observation.installState | Should -Be 1
        $result.observation.version | Should -BeExactly '2026.8'
        $result.observation.providerTimestamp | Should -BeExactly '2026-12-12T10:34:25'
        $result.observation.freshness | Should -BeExactly 'unknown-no-offset'
        @($calls | Where-Object { $_ -like 'POST *' }).Count | Should -Be 1
    }

    It 'reuses the delegated publisher app grant for the same read-only requests' {
        $sessionAuthType = 'Delegated'
        $sessionScopes[0] = 'DeviceManagementApps.ReadWrite.All'
        $result = & $scriptPath @settings
        $result.state | Should -BeExactly 'reported'
        @($calls | Where-Object { $_ -like 'GET *' }).Count | Should -Be 5
        @($calls | Where-Object { $_ -like 'POST *' }).Count | Should -Be 1
    }

    It 'rejects a publisher session missing <Missing> before any request' -ForEach @(
        @{Missing='DeviceManagementApps.ReadWrite.All'}
        @{Missing='DeviceManagementManagedDevices.Read.All'}
        @{Missing='Device.Read.All'}
        @{Missing='Group.Read.All'}
    ) {
        $sessionAuthType = 'Delegated'
        $sessionScopes[0] = 'DeviceManagementApps.ReadWrite.All'
        $sessionScopes = $sessionScopes -ne $Missing
        { & $scriptPath @settings } | Should -Throw '*read scopes*'
        $calls.Count | Should -Be 0
    }

    It 'returns awaiting-report for <Scenario>' -ForEach @(
        @{Scenario='an empty report'}, @{Scenario='a row for an earlier enrollment'}
    ) {
        if ($Scenario -eq 'an empty report') { $report.Values=@(); $report.TotalRowCount=0 }
        else { $report['Values'][0][1]='99999999-9999-4999-8999-999999999999' }
        $result = & $scriptPath @settings
        $result.state | Should -BeExactly 'awaiting-report'
        $result.observation | Should -BeNullOrEmpty
    }

    It 'rejects a string <Property> before requesting a report' -ForEach @(
        @{Property='securityEnabled'; SecurityEnabled='true'; MailEnabled=$false}
        @{Property='mailEnabled'; SecurityEnabled=$true; MailEnabled='false'}
    ) {
        $liveSecurityEnabled = $SecurityEnabled
        $liveMailEnabled = $MailEnabled
        { & $scriptPath @settings } | Should -Throw '*static group*'
        @($calls | Where-Object { $_ -like 'POST *' }).Count | Should -Be 0
    }

    It 'rejects <Scenario> before requesting a report' -ForEach @(
        @{Scenario='a replacement Mac'; Error='*exact managed pilot Mac*'}
        @{Scenario='an assignment to another group'; Error='*assigned exclusively*'}
    ) {
        if ($Scenario -eq 'a replacement Mac') { $liveSerial='C11111111111' }
        else { $liveAssignmentGroup='99999999-9999-4999-8999-999999999999' }
        { & $scriptPath @settings } | Should -Throw $Error
        @($calls | Where-Object { $_ -like 'POST *' }).Count | Should -Be 0
    }

    It 'rejects <Scenario>' -ForEach @(
        @{Scenario='an incomplete page'; Error='*incomplete*'}
        @{Scenario='duplicate device rows'; Error='*multiple rows*'}
        @{Scenario='a row for a different app'; Error='*different application*'}
        @{Scenario='an invalid timestamp'; Error='*unrecognized status*'}
        @{Scenario='an impossible calendar date'; Error='*invalid provider calendar timestamp*'}
    ) {
        switch ($Scenario) {
            'an incomplete page' { $report.TotalRowCount=21 }
            'duplicate device rows' { $report.TotalRowCount=2; $report.Values=@($row,$row) }
            'a row for a different app' { $report['Values'][0][0]='99999999-9999-4999-8999-999999999999' }
            'an invalid timestamp' { $report['Values'][0][5]='2026' }
            'an impossible calendar date' { $report['Values'][0][5]='2026-02-30T10:34:25Z' }
        }
        { & $scriptPath @settings } | Should -Throw $Error
    }

    It 'labels report timing <Expected>' -ForEach @(
        @{OffsetHours=1; AssignmentAction='assigned-staged'; Expected='future'}
        @{OffsetHours=-25; AssignmentAction='assigned-staged'; Expected='stale'}
        @{OffsetHours=-1; AssignmentAction='verified-existing'; Expected='unknown-assignment-timing'}
        @{OffsetHours=-3; AssignmentAction='assigned-staged'; Expected='unknown-assignment-timing'}
        @{OffsetHours=-1; AssignmentAction='assigned-staged'; Expected='recent-after-assignment-receipt'}
    ) {
        $receiptPath = Join-Path $stateFolder 'santa-intune-package-receipt.json'
        $original = Get-Content -Raw $receiptPath
        try {
            $receipt = $original | ConvertFrom-Json -AsHashtable -DateKind String
            $now = [DateTimeOffset]::UtcNow
            $receipt.action = $AssignmentAction
            $receipt.appliedAt = $now.AddHours(-2).ToString('o')
            $receipt | ConvertTo-Json -Depth 8 | Set-Content $receiptPath
            $timestamp = $now.AddHours($OffsetHours).ToString('o')
            $report['Values'][0][5] = $timestamp
            $result = & $scriptPath @settings
            $result.observation.providerTimestamp | Should -BeExactly $timestamp
            $result.observation.freshness | Should -BeExactly $Expected
        } finally { [IO.File]::WriteAllText($receiptPath, $original) }
    }
}
