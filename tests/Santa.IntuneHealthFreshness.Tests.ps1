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
        function Invoke-MgGraphRequest { param($Method,$Uri,$OutputType,$Body,$ContentType); throw 'Unmocked Graph request' }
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
        $runs = @()
        $caseOutput = Join-Path $TestDrive "$([guid]::NewGuid()).json"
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
                '/members\?' {
                    $response = @{value=@(@{'@odata.type'='#microsoft.graph.device';displayName='Pilot Mac';deviceId='entra-device';operatingSystem='MacMDM'})}
                    if ($fault -eq 'member page') { $response['@odata.nextLink'] = $null }
                    if ($fault -eq 'member type') { $response.value[0]['@odata.type'] = '#microsoft.graph.user' }
                    return [pscustomobject]$response
                }
                '/groups/' {
                    $response = @{id=$groupId;displayName='Pilot';securityEnabled=$true;mailEnabled=$false;groupTypes=@();membershipRule=$null}
                    if ($fault -eq 'group type') { $response.groupTypes = @('DynamicMembership') }
                    if ($fault -eq 'group rule') { $response.membershipRule = '(device.deviceOSType -eq "MacMDM")' }
                    if ($fault -eq 'group id') { $response.id = $tenant }
                    return [pscustomobject]$response
                }
                '/managedDevices\?' {
                    $response = @{value=@(@{id='managed-device';deviceName='Pilot Mac';operatingSystem='macOS'})}
                    if ($fault -eq 'device page') { $response['@odata.nextLink'] = $null }
                    return [pscustomobject]$response
                }
                '/deviceRunStates\?' {
                    $response = @{value=$runs}
                    if ($fault -eq 'run page') { $response['@odata.nextLink'] = $null }
                    return [pscustomobject]$response
                }
                '/deviceShellScripts/' {
                    $response = @{
                        id=$scriptId;displayName='Health';description='Owned health script';runAsAccount='system'
                        scriptContent=[Convert]::ToBase64String($healthBytes);lastModifiedDateTime=$published
                        groupAssignments=@(@{targetGroupId=$groupId});assignments=@()
                    }
                    if ($fault -eq 'assignment page') { $response['assignments@odata.nextLink'] = $null }
                    if ($fault -eq 'legacy assignment page') { $response['groupAssignments@odata.nextLink'] = $null }
                    return [pscustomobject]$response
                }
                '/deviceShellScripts\?' {
                    if ($fault -eq 'script inventory') { return [pscustomobject]@{value=@();'@odata.nextLink'=$null} }
                    if ($fault -in @('assignment page','legacy assignment page')) {
                        return [pscustomobject]@{value=@(@{
                            id=$scriptId; displayName="Santa $version health verification (azd-santa)"
                            description='[azd-santa:health:fixture] Template-owned macOS verification script.'
                        })}
                    }
                    throw 'Complete target reached health inventory.'
                }
                default { throw 'Unexpected Graph route' }
            }
        }
    }

    It 'the collector stops at <fault> without writing a result' -ForEach @(
        @{fault='group type';error='static membership';reads=1}
        @{fault='group rule';error='static membership';reads=1}
        @{fault='group id';error='identity or type';reads=1}
        @{fault='member page';error='exact one-device';reads=2}
        @{fault='member type';error='exact one-device';reads=2}
        @{fault='device page';error='exactly one matching Intune Mac';reads=3}
        @{fault='assignment page';error='assignment readback is incomplete';reads=4}
        @{fault='legacy assignment page';error='assignment readback is incomplete';reads=4}
        @{fault='run page';error='run state readback is incomplete';reads=5}
    ) {
        { & "$root/scripts/Get-SantaIntuneHealthStatus.ps1" -TenantId $tenant -ExpectedAccount $account -PublicationReceiptPath $receiptPath -OutputPath $caseOutput -UseExistingSession -AllowGraphReauthentication } |
            Should -Throw "*$error*"
        Should -Invoke Invoke-MgGraphRequest -Times $reads -Exactly
        $caseOutput | Should -Not -Exist
    }

    It 'the publisher stops at <fault> without a mutation or receipt' -ForEach @(
        @{fault='group type';error='static membership';reads=1}
        @{fault='group rule';error='static membership';reads=1}
        @{fault='group id';error='identity or type';reads=1}
        @{fault='member page';error='exact one-device';reads=2}
        @{fault='member type';error='exact one-device';reads=2}
        @{fault='script inventory';error='script inventory is incomplete';reads=3}
        @{fault='assignment page';error='assignment readback is incomplete';reads=4}
        @{fault='legacy assignment page';error='assignment readback is incomplete';reads=4}
        @{fault='no interaction approval';error='SantaGraph.SilentReuseUnavailable';reads=0;denyInteraction=$true}
        @{fault='complete target';error='Complete target reached health inventory';reads=3}
    ) {
        Mock Get-MgContext -ModuleName Santa.GraphReadContext {
            [pscustomobject]@{ TenantId=$tenant; Account=$account; AuthType='Delegated'
                Environment='Global'; ClientId=$clientId; ContextScope='Process'; TokenCredentialType='InteractiveBrowser'; Scopes=@(
                'DeviceManagementScripts.ReadWrite.All','DeviceManagementConfiguration.ReadWrite.All',
                'DeviceManagementManagedDevices.ReadWrite.All','Group.Read.All','Device.Read.All'
            ) }
        }
        $parameters = @{
            TenantId=$tenant; PilotGroupId=$groupId; ExpectedGroupDisplayName='Pilot'
            ExpectedDeviceName='Pilot Mac'; ExpectedAccount=$account; ReceiptPath=$caseOutput
        }
        { & "$root/scripts/Publish-SantaIntuneHealthScript.ps1" @parameters -AllowGraphReauthentication:(-not $denyInteraction) -Apply -Confirm:$false } |
            Should -Throw "*$error*"
        Should -Invoke Invoke-MgGraphRequest -Times $reads -Exactly -ParameterFilter { $Method -eq 'GET' }
        Should -Invoke Invoke-MgGraphRequest -Times 0 -Exactly -ParameterFilter { $Method -ne 'GET' }
        $caseOutput | Should -Not -Exist
    }

    It 'previews the script relative to the current PowerShell location' {
        $scriptFile = Join-Path $TestDrive 'pilot health.sh'
        [IO.File]::WriteAllBytes($scriptFile, $healthBytes)
        $parameters = @{
            TenantId=$tenant; PilotGroupId=$groupId; ExpectedGroupDisplayName='Pilot'
            ExpectedDeviceName='Pilot Mac'; ExpectedAccount=$account; ReceiptPath=$caseOutput
        }
        Push-Location -LiteralPath $TestDrive
        try {
            $result = & "$root/scripts/Publish-SantaIntuneHealthScript.ps1" @parameters -ScriptPath './pilot health.sh' | ConvertFrom-Json
        } finally { Pop-Location }
        $result.mode | Should -BeExactly 'what-if'
        $result.fileName | Should -BeExactly 'pilot health.sh'
        $result.sha256 | Should -BeExactly ([Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($healthBytes)))
        Should -Invoke Connect-MgGraph -Times 0 -Exactly
        Should -Invoke Invoke-MgGraphRequest -Times 0 -Exactly
        $caseOutput | Should -Not -Exist
    }

    It 'hashes the script snapshot without reopening the path' {
        $scriptFile = Join-Path $TestDrive 'snapshot.sh'
        [IO.File]::WriteAllBytes($scriptFile, $healthBytes)
        Mock Get-FileHash { [pscustomobject]@{Hash=('0' * 64)} }
        $parameters = @{
            TenantId=$tenant; PilotGroupId=$groupId; ExpectedGroupDisplayName='Pilot'
            ExpectedDeviceName='Pilot Mac'; ExpectedAccount=$account; ReceiptPath=$caseOutput
        }
        $result = & "$root/scripts/Publish-SantaIntuneHealthScript.ps1" @parameters -ScriptPath $scriptFile | ConvertFrom-Json
        $result.sha256 | Should -BeExactly ([Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($healthBytes)))
        Should -Invoke Get-FileHash -Times 0 -Exactly
        Should -Invoke Connect-MgGraph -Times 0 -Exactly
        Should -Invoke Invoke-MgGraphRequest -Times 0 -Exactly
        $caseOutput | Should -Not -Exist
    }

    It 'reports <label> as <expected>' -ForEach @(
        @{label='fresh success with CRLF'; hours=-1; marker='normal'; state='success'; expected='passed'}
        @{label='fresh success without the compatibility switch'; hours=-1; marker='normal'; state='success'; expected='passed'; legacy=$true}
        @{label='stale success with recent service update'; hours=-48; marker='normal'; state='success'; expected='stale'}
        @{label='success within an explicit bound'; hours=-48; marker='normal'; state='success'; expected='passed'; maximum=72}
        @{label='missing capture'; hours=-1; marker='missing'; state='success'; expected='invalid-evidence'}
        @{label='malformed capture'; hours=-1; marker='malformed'; state='success'; expected='invalid-evidence'}
        @{label='duplicate capture'; hours=-1; marker='duplicate'; state='success'; expected='invalid-evidence'}
        @{label='conflicting result markers'; hours=-1; marker='conflicting-result'; state='success'; expected='failed'}
        @{label='duplicate device marker with an empty value'; hours=-1; marker='duplicate-name'; state='success'; expected='failed'}
        @{label='conflicting reported version'; hours=-1; marker='duplicate-version'; state='success'; expected='failed'}
        @{label='success with a missing error code'; hours=-1; marker='normal'; state='success'; expected='failed'; invalidCode='missing'}
        @{label='success with a string error code'; hours=-1; marker='normal'; state='success'; expected='failed'; invalidCode='text'}
        @{label='success with a fractional error code'; hours=-1; marker='normal'; state='success'; expected='failed'; invalidCode='fraction'}
        @{label='success with a 64-bit integer error code'; hours=-1; marker='normal'; state='success'; expected='passed'; longCode=$true}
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
        if ($marker -eq 'conflicting-result') { $lines += 'result=failed' }
        if ($marker -eq 'duplicate-name') { $lines += 'computerName=' }
        if ($marker -eq 'duplicate-version') { $lines += 'expectedSantaVersion=another-version' }
        $message = $lines -join ([string][char]13+[char]10)
        $update = if ($futureReport) { $now.AddHours(2) } elseif ($earlierReport) { $published.AddMinutes(-1) } else { $reported }
        $runs = @(if ($state -ne 'absent') {
            $run = @{id='run';managedDevice=@{id='managed-device'};resultMessage=$message;runState=$state;errorCode=0;lastStateUpdateDateTime=$update}
            if ($longCode) { $run.errorCode = [long]0 }
            if ($invalidCode -eq 'missing') { $run.Remove('errorCode') }
            if ($invalidCode -eq 'text') { $run.errorCode = '0' }
            if ($invalidCode -eq 'fraction') { $run.errorCode = 0.25 }
            $run
        })
        $parameters = @{TenantId=$tenant;ExpectedAccount=$account;PublicationReceiptPath=$receiptPath;OutputPath=$outputPath;UseExistingSession=(-not $legacy);AllowGraphReauthentication=$true}
        if ($maximum) { $parameters.MaximumEvidenceAgeHours = $maximum }
        & "$root/scripts/Get-SantaIntuneHealthStatus.ps1" @parameters
        Should -Invoke Connect-MgGraph -Times 0 -Exactly
        $result = Get-Content -LiteralPath $outputPath -Raw | ConvertFrom-Json -DateKind String
        $result.status | Should -BeExactly $expected
        $result.schemaVersion | Should -BeExactly '1.0'
        $result.maximumEvidenceAgeHours | Should -Be ($maximum ?? 24)
        ([DateTimeOffset]$result.collectedUtc) | Should -BeGreaterOrEqual $now
        if ($state -ne 'absent') { $result.run.resultMessage | Should -BeExactly $message }
        if ($invalidCode) { $null -eq $result.run.errorCode | Should -BeTrue }
        if ($marker -notin @('missing','malformed','duplicate') -and $state -ne 'absent') {
            $result.captureAgeSeconds | Should -Be (([DateTimeOffset]$result.collectedUtc - [DateTimeOffset]$time).TotalSeconds)
        } else {
            $result.captureAgeSeconds | Should -BeNullOrEmpty
        }
    }

    It 'accepts the explicitly selected approved custom client' {
        $clientId = '55555555-5555-4555-8555-555555555555'
        $runs = @()
        & "$root/scripts/Get-SantaIntuneHealthStatus.ps1" -TenantId $tenant -ExpectedAccount $account `
            -PublicationReceiptPath $receiptPath -OutputPath $outputPath -GraphClientId $clientId -AllowGraphReauthentication
        Should -Invoke Connect-MgGraph -Times 0 -Exactly
        (Get-Content -LiteralPath $outputPath -Raw | ConvertFrom-Json).status | Should -BeExactly 'pending'
    }

    It 'treats the legacy existing-session switch as insufficient authorization to prompt' {
        { & "$root/scripts/Get-SantaIntuneHealthStatus.ps1" -TenantId $tenant -ExpectedAccount $account -PublicationReceiptPath $receiptPath -OutputPath $caseOutput -UseExistingSession } |
            Should -Throw '*SantaGraph.SilentReuseUnavailable*'
        Should -Invoke Connect-MgGraph -Times 0 -Exactly
        Should -Invoke Invoke-MgGraphRequest -Times 0 -Exactly
        $caseOutput | Should -Not -Exist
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

    It 'rejects a noncanonical <Field> after explicit interaction approval' -ForEach @(
        @{ Field = 'Account'; ErrorId = 'WrongAccount' }
        @{ Field = 'Environment'; ErrorId = 'IncompatibleSession' }
        @{ Field = 'TokenCredentialType'; ErrorId = 'IncompatibleSession' }
        @{ Field = 'ContextScope'; ErrorId = 'WrongContextScope' }
        @{ Field = 'Scopes'; ErrorId = 'MissingScope' }
    ) {
        $noncanonicalOutput = Join-Path $TestDrive "noncanonical-$Field.json"
        $candidate = @{
            TenantId = $tenant; Account = $account; Environment = 'Global'; AuthType = 'Delegated'
            ClientId = $clientId; ContextScope = 'Process'; TokenCredentialType = 'InteractiveBrowser'; Scopes = @(
                'DeviceManagementScripts.Read.All','DeviceManagementManagedDevices.Read.All','Group.Read.All','Device.Read.All'
            )
        }
        if ($Field -eq 'Scopes') { $candidate.Scopes[0] = $candidate.Scopes[0].Insert(2, [char]0x00ad) }
        else { $candidate[$Field] = $candidate[$Field].Insert(2, [char]0x00ad) }
        Mock Get-MgContext -ModuleName Santa.GraphReadContext { [pscustomobject]$candidate }

        { & "$root/scripts/Get-SantaIntuneHealthStatus.ps1" -TenantId $tenant -ExpectedAccount $account -PublicationReceiptPath $receiptPath -OutputPath $noncanonicalOutput -UseExistingSession -AllowGraphReauthentication } |
            Should -Throw "*SantaGraph.$ErrorId*"
        Should -Invoke Connect-MgGraph -Times 0 -Exactly
        Should -Invoke Invoke-MgGraphRequest -Times 0 -Exactly
        $noncanonicalOutput | Should -Not -Exist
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
