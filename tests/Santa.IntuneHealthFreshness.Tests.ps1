#Requires -Version 7.6
Describe 'Intune Santa health freshness' {
    BeforeAll {
        $root = Split-Path $PSScriptRoot -Parent
        $tenant = '11111111-1111-4111-8111-111111111111'
        $groupId = '22222222-2222-4222-8222-222222222222'
        $scriptId = '33333333-3333-4333-8333-333333333333'
        $account = 'operator@example.invalid'
        $receiptPath = Join-Path $TestDrive 'publication.json'
        $outputPath = Join-Path $TestDrive 'health.json'
        $healthBytes = [IO.File]::ReadAllBytes((Join-Path $root 'scripts/live-response/Get-SantaHealth.sh'))
        $version = (Get-Content "$root/package/santa.lock.json" -Raw | ConvertFrom-Json).release.tag
        @{
            template = 'azd-santa'; objectType = 'intune-device-shell-script'; tenantId = $tenant
            environmentName = 'default'; scriptId = $scriptId; assignmentGroupId = $groupId
            sha256 = [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($healthBytes))
            assignmentGroupName = 'Pilot'; expectedDeviceName = 'Pilot Mac'; displayName = 'Health'
            description = 'Owned health script'
        } | ConvertTo-Json | Set-Content -LiteralPath $receiptPath
        function Connect-MgGraph { param($TenantId,$Scopes,$ContextScope,[switch]$NoWelcome); throw 'Unmocked sign-in' }
        function Get-MgContext { throw 'Unmocked Graph context' }
        function Invoke-MgGraphRequest { param($Method,$Uri,$OutputType); throw 'Unmocked Graph request' }
        $contextModule = Import-Module (Join-Path $root 'scripts/Santa.GraphReadContext.psm1') -Force -PassThru
        $clientId = '14d82eec-204b-4c2f-b7e8-296a70dab67e'
    }

    AfterAll {
        if ($contextModule) { Remove-Module -ModuleInfo $contextModule -Force }
    }

    BeforeEach {
        $now = [DateTimeOffset]::UtcNow
        $published = $now.AddDays(-30)
        $reported = $now.AddMinutes(-10)
        Mock Connect-MgGraph { throw 'Graph sign-in must not start' }
        Mock Get-MgContext -ModuleName Santa.GraphReadContext {
            [pscustomobject]@{ tenantId = $tenant; account = $account; authType = 'Delegated'
                environment = 'Global'; clientId = $clientId; contextScope = 'Process'; tokenCredentialType = 'InteractiveBrowser'; scopes = @(
                'DeviceManagementScripts.Read.All','DeviceManagementManagedDevices.Read.All','Group.Read.All','Device.Read.All'
            ) }
        }
        Mock Invoke-MgGraphRequest {
            $Method | Should -Be 'GET'
            switch -Regex ($Uri) {
                '/members\?' { return @{value=@(@{'@odata.type'='#microsoft.graph.device';displayName='Pilot Mac';deviceId='entra-device';operatingSystem='MacMDM'})} }
                '/groups/' { return @{displayName='Pilot';securityEnabled=$true;mailEnabled=$false} }
                '/managedDevices\?' { return @{value=@(@{id='managed-device';deviceName='Pilot Mac';operatingSystem='macOS'})} }
                '/deviceRunStates\?' { return @{value=$runs} }
                '/deviceShellScripts/' {
                    return @{
                        id=$scriptId;displayName='Health';description='Owned health script';runAsAccount='system'
                        scriptContent=[Convert]::ToBase64String($healthBytes);lastModifiedDateTime=$published
                        groupAssignments=@(@{targetGroupId=$groupId});assignments=@()
                    }
                }
                default { throw 'Unexpected Graph route' }
            }
        }
    }

    It 'reports <label> as <expected>' -ForEach @(
        @{label='fresh success with CRLF'; hours=-1; marker='normal'; state='success'; expected='passed'}
        @{label='fresh success without the compatibility switch'; hours=-1; marker='normal'; state='success'; expected='passed'; legacy=$true}
        @{label='stale success with recent service update'; hours=-48; marker='normal'; state='success'; expected='stale'}
        @{label='success within an explicit bound'; hours=-48; marker='normal'; state='success'; expected='passed'; maximum=72}
        @{label='missing capture'; hours=-1; marker='missing'; state='success'; expected='invalid-evidence'}
        @{label='malformed capture'; hours=-1; marker='malformed'; state='success'; expected='invalid-evidence'}
        @{label='duplicate capture'; hours=-1; marker='duplicate'; state='success'; expected='invalid-evidence'}
        @{label='future capture'; hours=2; marker='normal'; state='success'; expected='invalid-evidence'}
        @{label='future service update'; hours=-1; marker='normal'; state='success'; expected='invalid-evidence'; futureReport=$true}
        @{label='execution failed'; hours=-48; marker='malformed'; state='fail'; expected='failed'}
        @{label='pending work'; hours=-1; marker='missing'; state='pending'; expected='pending'}
        @{label='no run'; hours=-1; marker='missing'; state='absent'; expected='pending'}
        @{label='result for an earlier publication'; hours=-800; marker='normal'; state='success'; expected='pending'; earlierReport=$true}
    ) {
        $time = $now.AddHours($hours).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
        $lines = @("computerName=Pilot Mac","expectedSantaVersion=$version",'result=passed')
        if ($marker -ne 'missing') {
            $lines += if ($marker -eq 'malformed') { 'capturedAtUtc=yesterday' } else { "capturedAtUtc=$time" }
        }
        if ($marker -eq 'duplicate') { $lines += "capturedAtUtc=$time" }
        $message = $lines -join ([string][char]13+[char]10)
        $update = if ($futureReport) { $now.AddHours(2) } elseif ($earlierReport) { $published.AddMinutes(-1) } else { $reported }
        $runs = if ($state -eq 'absent') { @() } else {
            @(@{id='run';managedDevice=@{id='managed-device'};resultMessage=$message;runState=$state;errorCode=0;lastStateUpdateDateTime=$update})
        }
        $parameters = @{TenantId=$tenant;ExpectedAccount=$account;PublicationReceiptPath=$receiptPath;OutputPath=$outputPath;UseExistingSession=(-not $legacy)}
        if ($maximum) { $parameters.MaximumEvidenceAgeHours = $maximum }
        & "$root/scripts/Get-SantaIntuneHealthStatus.ps1" @parameters
        Should -Invoke Connect-MgGraph -Times 0 -Exactly
        $result = Get-Content -LiteralPath $outputPath -Raw | ConvertFrom-Json -DateKind String
        $result.status | Should -BeExactly $expected
        $result.schemaVersion | Should -BeExactly '1.0'
        $result.maximumEvidenceAgeHours | Should -Be ($maximum ?? 24)
        ([DateTimeOffset]$result.collectedUtc) | Should -BeGreaterOrEqual $now
        if ($state -ne 'absent') { $result.run.resultMessage | Should -BeExactly $message }
        if ($marker -eq 'normal' -and $state -ne 'absent') {
            $result.captureAgeSeconds | Should -Be (([DateTimeOffset]$result.collectedUtc - [DateTimeOffset]$time).TotalSeconds)
        } else {
            $result.captureAgeSeconds | Should -BeNullOrEmpty
        }
    }

    It 'accepts the explicitly selected approved custom client' {
        $clientId = '55555555-5555-4555-8555-555555555555'
        $runs = @()
        & "$root/scripts/Get-SantaIntuneHealthStatus.ps1" -TenantId $tenant -ExpectedAccount $account `
            -PublicationReceiptPath $receiptPath -OutputPath $outputPath -GraphClientId $clientId
        Should -Invoke Connect-MgGraph -Times 0 -Exactly
        (Get-Content -LiteralPath $outputPath -Raw | ConvertFrom-Json).status | Should -BeExactly 'pending'
    }

    It 'refuses a missing SDK context without prompting or making a Graph request' {
        Mock Get-MgContext -ModuleName Santa.GraphReadContext { $null }
        { & "$root/scripts/Get-SantaIntuneHealthStatus.ps1" -TenantId $tenant -ExpectedAccount $account -PublicationReceiptPath $receiptPath -OutputPath $outputPath -UseExistingSession } |
            Should -Throw '*SantaGraph.NoSession*'
        Should -Invoke Connect-MgGraph -Times 0 -Exactly
        Should -Invoke Invoke-MgGraphRequest -Times 0 -Exactly
    }

    It 'stops the default collector on a missing context without calling Connect-MgGraph' {
        # Mock either implementation's context lookup so this regression can run against main.
        Mock Get-MgContext { $null }
        Mock Get-MgContext -ModuleName Santa.GraphReadContext { $null }
        $missingSessionOutput = Join-Path $TestDrive 'missing-session.json'
        { & "$root/scripts/Get-SantaIntuneHealthStatus.ps1" -TenantId $tenant -ExpectedAccount $account -PublicationReceiptPath $receiptPath -OutputPath $missingSessionOutput } |
            Should -Throw '*SantaGraph.NoSession*'
        Should -Invoke Connect-MgGraph -Times 0 -Exactly
        Should -Invoke Invoke-MgGraphRequest -Times 0 -Exactly
        $missingSessionOutput | Should -Not -Exist
    }

    It 'refuses a cached context with <reason> before sending a request' -ForEach @(
        @{ reason='wrong tenant'; field='TenantId'; value='44444444-4444-4444-8444-444444444444'; errorId='WrongTenant' }
        @{ reason='array tenant'; field='TenantId'; value=@(); errorId='WrongTenant' }
        @{ reason='wrong account'; field='Account'; value='another@example.invalid'; errorId='WrongAccount' }
        @{ reason='wrong cloud'; field='Environment'; value='USGov'; errorId='IncompatibleSession' }
        @{ reason='device-code credential'; field='TokenCredentialType'; value='DeviceCode'; errorId='IncompatibleSession' }
        @{ reason='array credential'; field='TokenCredentialType'; value=@('InteractiveBrowser'); errorId='IncompatibleSession' }
        @{ reason='app-only authorization'; field='AuthType'; value='AppOnly'; errorId='IncompatibleSession' }
        @{ reason='wrong client'; field='ClientId'; value='99999999-9999-4999-8999-999999999999'; errorId='WrongClient' }
        @{ reason='wrong lifetime'; field='ContextScope'; value='CurrentUser'; errorId='WrongContextScope' }
        @{ reason='missing read scopes'; field='Scopes'; value=@('Group.Read.All'); errorId='MissingScope' }
    ) {
        $candidate = @{
            TenantId = $tenant; Account = $account; Environment = 'Global'; AuthType = 'Delegated'
            ClientId = $clientId; ContextScope = 'Process'; TokenCredentialType = 'InteractiveBrowser'; Scopes = @(
                'DeviceManagementScripts.Read.All','DeviceManagementManagedDevices.Read.All','Group.Read.All','Device.Read.All'
            )
        }
        $candidate[$field] = $value
        Mock Get-MgContext -ModuleName Santa.GraphReadContext { [pscustomobject]$candidate }
        { & "$root/scripts/Get-SantaIntuneHealthStatus.ps1" -TenantId $tenant -ExpectedAccount $account -PublicationReceiptPath $receiptPath -OutputPath $outputPath -UseExistingSession } |
            Should -Throw "*SantaGraph.$errorId*"
        Should -Invoke Connect-MgGraph -Times 0 -Exactly
        Should -Invoke Invoke-MgGraphRequest -Times 0 -Exactly
    }
}
