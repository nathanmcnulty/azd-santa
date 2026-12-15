#Requires -Version 7.6
Describe 'Workshop profile inspection' {
    BeforeAll {
        $root = Split-Path -Parent $PSScriptRoot
        $command = Join-Path $root 'scripts/Get-SantaWorkshopProfileInspection.ps1'
        $template = Get-Content -Raw (Join-Path $PSScriptRoot 'fixtures/provider-plan/synthetic.mobileconfig')
        $fixtureHost = 'synthetic-school.workshop.cloud'
        $tokenValue = 'SYNTHETIC-CANARY-NOT-A-CREDENTIAL'
        $base = $template.Replace('https://synthetic-provider.invalid/santa/',"https://$fixtureHost/santa")
        $profilePath = Join-Path $TestDrive 'workshop.mobileconfig'
    }

    It 'reports a matching token envelope and preserves the native qualification boundary' {
        [IO.File]::WriteAllText($profilePath, $base)
        $json = & $command -ProfilePath $profilePath -ExpectedTenantHost $fixtureHost
        $output = $json | ConvertFrom-Json
        $output.state | Should -BeExactly 'review-required'
        $output.profileSha256 | Should -BeExactly (Get-FileHash $profilePath).Hash.ToLowerInvariant()
        $output.expectedWorkshopTargetMatched | Should -BeTrue
        $output.authentication | Should -BeExactly 'bearer-header-observed'
        $output.clientMode | Should -BeExactly 'monitor'
        $output.transferSetting | Should -BeExactly 'unspecified'
        $output.publicationAllowed | Should -BeFalse
        $json | Should -Not -Match ([regex]::Escape($tokenValue))
        $json | Should -Not -Match ([regex]::Escape($fixtureHost))
    }

    It 'counts ordinally distinct setting names without exposing their names or values' {
        [IO.File]::WriteAllText($profilePath, $base)
        $baseline = & $command -ProfilePath $profilePath -ExpectedTenantHost $fixtureHost | ConvertFrom-Json

        $fixture = $base.Replace('<key>ClientMode</key><integer>1</integer>',
            '<key>ClientMode</key><integer>1</integer><key>Clie&#173;ntMode</key><string>UNFAMILIAR-SETTING-VALUE</string>' +
            '<key>clientmode</key><integer>1</integer>')
        [IO.File]::WriteAllText($profilePath, $fixture)
        $json = & $command -ProfilePath $profilePath -ExpectedTenantHost $fixtureHost
        $result = $json | ConvertFrom-Json
        $result.additionalSettingCount | Should -Be ($baseline.additionalSettingCount + 2)
        $result.clientMode | Should -BeExactly 'monitor'
        $result.publicationAllowed | Should -BeFalse
        $json | Should -Not -MatchExactly ('UNFAMILIAR-SETTING-VALUE|clientmode|Clie{0}ntMode' -f [char]0x00ad)
    }

    It 'reports unspecified client mode and transfer when both settings are absent' {
        $fixture = $base.Replace('<key>ClientMode</key><integer>1</integer>', '')
        [IO.File]::WriteAllText($profilePath, $fixture)
        $result = & $command -ProfilePath $profilePath -ExpectedTenantHost $fixtureHost | ConvertFrom-Json
        $result.clientMode | Should -BeExactly 'unspecified'
        $result.transferSetting | Should -BeExactly 'unspecified'
        $result.publicationAllowed | Should -BeFalse
    }

    It 'identifies certificate-channel and binary settings without treating them as compatible' {
        $input = $base.Replace("https://$fixtureHost/santa","https://mtls.$fixtureHost/santa/") -replace '<key>SyncExtraHeaders</key><dict>.*?</dict>','<key>SyncEnableProtoTransfer</key><true/>'
        [IO.File]::WriteAllText($profilePath, $input)
        $result = & $command -ProfilePath $profilePath -ExpectedTenantHost $fixtureHost | ConvertFrom-Json
        $result.authentication | Should -BeExactly 'certificate-channel-review-required'
        $result.transferSetting | Should -BeExactly 'binary'
        $result.state | Should -BeExactly 'review-required'
        $result.publicationAllowed | Should -BeFalse
    }

    It 'rejects <Scenario> with fixed diagnostics' -ForEach @(
        @{Scenario='another tenant'; Old='https://synthetic-school.workshop.cloud/santa'; New='https://other.workshop.cloud/santa'; Error='*SyncTargetMismatch*'}
        @{Scenario='lookalike host'; Old='https://synthetic-school.workshop.cloud/santa'; New='https://synthetic-school.workshop.cloud.invalid/santa'; Error='*SyncTargetMismatch*'}
        @{Scenario='a URL credential'; Old='https://synthetic-school.workshop.cloud/santa'; New='https://synthetic-school.workshop.cloud/santa?token=private'; Error='*SyncTargetMismatch*'}
        @{Scenario='a different path case'; Old='https://synthetic-school.workshop.cloud/santa'; New='https://synthetic-school.workshop.cloud/Santa'; Error='*SyncTargetMismatch*'}
        @{Scenario='a certificate URL with a bearer header'; Old='https://synthetic-school.workshop.cloud/santa'; New='https://mtls.synthetic-school.workshop.cloud/santa'; Error='*CertificateAndHeadersRequireReview*'}
        @{Scenario='a bearer header with a client certificate setting'; Old='<key>SyncExtraHeaders</key>'; New='<key>ClientAuthCertificateCommonName</key><string>Synthetic</string><key>SyncExtraHeaders</key>'; Error='*TokenEnvelopeRequiresReview*'}
        @{Scenario='a boolean configuration PayloadType'; Old='<key>PayloadType</key><string>Configuration</string>'; New='<key>PayloadType</key><true/>'; Error='*ProfileUnreadableOrMalformed*'}
        @{Scenario='a boolean Santa PayloadType'; Old='<key>PayloadType</key><string>com.northpolesec.santa</string>'; New='<key>PayloadType</key><true/>'; Error='*ProfileUnreadableOrMalformed*'}
        @{Scenario='malformed destination key'; Old='<key>SyncBaseURL</key>'; New='<key>Sync<unexpected/>BaseURL</key>'; Error='*ProfileUnreadableOrMalformed*'}
        @{Scenario='namespaced plist'; Old='<plist version="1.0">'; New='<plist version="1.0" xmlns="urn:synthetic">'; Error='*ProfileUnreadableOrMalformed*'}
        @{Scenario='namespaced destination key'; Old='<key>SyncBaseURL</key>'; New='<key xmlns="urn:synthetic">SyncBaseURL</key>'; Error='*ProfileUnreadableOrMalformed*'}
        @{Scenario='text between dictionary entries'; Old='<key>SyncBaseURL</key>'; New='unexpected<key>SyncBaseURL</key>'; Error='*ProfileUnreadableOrMalformed*'}
        @{Scenario='nonordinal configuration PayloadType'; Old='<string>Configuration</string>'; New='<string>Confi&#173;guration</string>'; Error='*ProfileUnreadableOrMalformed*'}
        @{Scenario='nonordinal Santa PayloadType'; Old='<string>com.northpolesec.santa</string>'; New='<string>com.northpolesec.san&#173;ta</string>'; Error='*ProfileUnreadableOrMalformed*'}
        @{Scenario='Lockdown'; Old='<key>ClientMode</key><integer>1</integer>'; New='<key>ClientMode</key><integer>2</integer>'; Error='*MonitorRequired*'}
        @{Scenario='unrecognized authentication'; Old='<key>Authorization</key>'; New='<key>Other-Authorization</key>'; Error='*TokenEnvelopeRequiresReview*'}
        @{Scenario='duplicate credential fields'; Old='<key>Authorization</key>'; New='<key>Authorization</key><string>Bearer other</string><key>Authorization</key>'; Error='*ProfileUnreadableOrMalformed*'}
    ) {
        [IO.File]::WriteAllText($profilePath, $base.Replace($Old,$New))
        { & $command -ProfilePath $profilePath -ExpectedTenantHost $fixtureHost } | Should -Throw $Error
    }

    It 'does not retain credential-shaped values in caller error history for <Scenario>' -ForEach @(
        @{ Scenario='malformed integer'; BadValue='<key>ClientMode</key><integer>PRIVATE-WORKSHOP-CANARY</integer>' }
        @{ Scenario='invalid XML'; BadValue='<key>ClientMode</key><PRIVATE-WORKSHOP-CANARY>' }
    ) {
        [IO.File]::WriteAllText($profilePath, $base.Replace('<key>ClientMode</key><integer>1</integer>', $BadValue))
        $before = @($Error)
        $message = try { & $command -ProfilePath $profilePath -ExpectedTenantHost $fixtureHost }
            catch { $_.Exception.Message }
        $message | Should -BeExactly 'SantaWorkshop.ProfileUnreadableOrMalformed'
        $newErrors = @($Error | Where-Object { $before -notcontains $_ })
        ($newErrors | Out-String) | Should -Not -Match 'PRIVATE-WORKSHOP-CANARY'
        foreach ($record in $newErrors) {
            $record.Exception.ToString() | Should -Not -Match 'PRIVATE-WORKSHOP-CANARY'
        }
    }
}
