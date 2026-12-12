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
        $output.publicationAllowed | Should -BeFalse
        $json | Should -Not -Match ([regex]::Escape($tokenValue))
        $json | Should -Not -Match ([regex]::Escape($fixtureHost))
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
        @{Scenario='Lockdown'; Old='<key>ClientMode</key><integer>1</integer>'; New='<key>ClientMode</key><integer>2</integer>'; Error='*MonitorRequired*'}
        @{Scenario='unrecognized authentication'; Old='<key>Authorization</key>'; New='<key>Other-Authorization</key>'; Error='*TokenEnvelopeRequiresReview*'}
        @{Scenario='duplicate credential fields'; Old='<key>Authorization</key>'; New='<key>Authorization</key><string>Bearer other</string><key>Authorization</key>'; Error='*ProfileUnreadableOrMalformed*'}
    ) {
        [IO.File]::WriteAllText($profilePath, $base.Replace($Old,$New))
        { & $command -ProfilePath $profilePath -ExpectedTenantHost $fixtureHost } | Should -Throw $Error
    }
}
