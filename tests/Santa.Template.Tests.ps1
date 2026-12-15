#Requires -Version 7.6
BeforeAll {
    $script:root = Split-Path -Parent $PSScriptRoot
    Import-Module (Join-Path $script:root 'scripts/Santa.Template.psm1') -Force
    $script:generated = Join-Path $TestDrive 'profiles'
    New-SantaProfileSet -Organization 'Test Organization' -OutputPath $script:generated | Out-Null
}

Describe 'Release lock and profiles' {
    It 'pins the selected immutable release and identity' {
        $lock = Get-SantaLock
        $lock.release.tag | Should -Be '2026.8'
        $lock.release.sourceCommit | Should -Match '^[0-9a-f]{40}$'
        $lock.platform.supportedMacOSMajors | Should -Contain 27
        $lock.identity.teamId | Should -Be 'ZMCG7MLDV9'
        $lock.verification.packageSignature.status | Should -Be 'required-not-yet-proven'
    }

    It 'generates valid profiles in prerequisite order without the network extension' {
        $result = Test-SantaProfileSet -ProfilePath $script:generated
        $result.valid | Should -BeTrue
        $result.profiles | Should -Be @('10-system-extension.mobileconfig','20-tcc.mobileconfig','30-service-management.mobileconfig','40-configuration.mobileconfig','50-notifications.mobileconfig')
        (Get-Content -Raw (Join-Path $script:generated '10-system-extension.mobileconfig')) | Should -Not -Match 'santa\.netd'
        foreach ($profileName in $result.profiles) {
            $profileText = Get-Content -Raw (Join-Path $script:generated $profileName)
            ([regex]::Matches($profileText, '<key>PayloadUUID</key>')).Count | Should -Be 2 -Because "the top-level and inner payloads in '$profileName' both require stable UUIDs"
        }
    }

    It 'detects package tampering before Apple verification' {
        $fake = Join-Path $TestDrive 'santa.pkg'
        Set-Content -LiteralPath $fake -Value 'tampered'
        { Test-SantaPackageHash -Path $fake } | Should -Throw '*mismatch*'
    }

    It 'accepts a macOS verification receipt bound to the release lock' {
        Test-SantaPackageVerificationReceipt -Path (Join-Path $script:root 'tests/fixtures/package/verified.json') | Should -BeTrue
    }

    It 'rejects a wrong <Check> output digest with all other receipt fields intact' -ForEach @(
        # Raw package SHA-256 and SHA-256 of metadata text with an extra LF, respectively.
        @{ Check = 'sha256'; Digest = '0aaa970c7ddc63fe6a55c3144c825acb7f6bfa9cb15bcba1bffcaf2b5efc952a' }
        @{ Check = 'packageMetadata'; Digest = 'c941dcb23d6ae149c08b371d73ddb1104e67a0fbe607e86066cba7a81c286312' }
    ) {
        $receipt = Get-Content -Raw (Join-Path $script:root 'tests/fixtures/package/verified.json') | ConvertFrom-Json
        $receipt.checks.$Check.outputSha256 = $Digest
        $path = Join-Path $TestDrive "$Check-output-digest.json"
        $receipt | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $path
        { Test-SantaPackageVerificationReceipt -Path $path } | Should -Throw "*checks.$Check.outputSha256*"
    }

    It 'rejects signing identity and package metadata drift' {
        $receipt = Get-Content -Raw (Join-Path $script:root 'tests/fixtures/package/verified.json') | ConvertFrom-Json
        foreach ($mutation in @(
                @{ Path = 'teamId'; Value = 'AAAAAAAAAA'; Error = '*teamId*' },
                @{ Path = 'certificate'; Value = 'Developer ID Installer: Unexpected'; Error = '*installerCertificateCommonName*' },
                @{ Path = 'version'; Value = '2026.8.999'; Error = '*version*' }
            )) {
            $copy = $receipt | ConvertTo-Json -Depth 20 | ConvertFrom-Json
            if ($mutation.Path -eq 'teamId') { $copy.identity.teamId = $mutation.Value }
            elseif ($mutation.Path -eq 'certificate') { $copy.identity.installerCertificateCommonName = $mutation.Value }
            else { $copy.package.version = $mutation.Value }
            $path = Join-Path $TestDrive "$($mutation.Path)-receipt.json"
            $copy | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $path
            { Test-SantaPackageVerificationReceipt -Path $path } | Should -Throw $mutation.Error
        }
    }

    It 'preserves the pinned Santa license and dependency notices with verified artifacts' {
        $projectLicense = Get-Content -Raw (Join-Path $script:root 'LICENSE')
        $notice = Get-Content -Raw (Join-Path $script:root 'THIRD_PARTY_NOTICES.md')
        $workflow = Get-Content -Raw (Join-Path $script:root '.github/workflows/verify-santa-package.yml')
        $license = Get-Content -Raw (Join-Path $script:root 'third_party/santa-2026.8/LICENSE.txt')
        $dependencyNotices = Get-Content -Raw (Join-Path $script:root 'third_party/santa-2026.8/ThirdPartyLicenses.txt')

        $projectLicense | Should -Match 'free and unencumbered software released into the public domain'
        $projectLicense | Should -Match 'THE SOFTWARE IS PROVIDED "AS IS"'
        $notice | Should -Match 'released under the \[Unlicense\]\(LICENSE\)'
        $notice | Should -Match 'santa/blob/2026\.8/LICENSE'
        $notice | Should -Match 'exact upstream Santa PKG is checked in under'
        $notice | Should -Match 'PKG is not modified or repackaged'
        $workflow | Should -Match 'third_party/santa-2026\.8/LICENSE\.txt'
        $workflow | Should -Match 'third_party/santa-2026\.8/ThirdPartyLicenses\.txt'
        $license | Should -Match 'Apache License\s+Version 2\.0, January 2004'
        $dependencyNotices | Should -Match 'Third Party Licenses'
    }
}

Describe 'Readiness and rule safety' {
    It 'parses deployment-only and synchronized santactl status separately' {
        $monitor = ConvertFrom-SantactlStatus -Text (Get-Content -Raw (Join-Path $script:root 'tests/fixtures/santactl/status-monitor.txt'))
        $synced = ConvertFrom-SantactlStatus -Text (Get-Content -Raw (Join-Path $script:root 'tests/fixtures/santactl/status-synced.txt'))
        $monitor.mode | Should -Be 'MONITOR'
        $monitor.syncConfigured | Should -BeFalse
        $synced.syncConfigured | Should -BeTrue
        $synced.lastSuccessfulFullSync | Should -Not -BeNullOrEmpty
    }

    It 'accepts complete fresh endpoint evidence' {
        $state = Get-Content -Raw (Join-Path $script:root 'tests/fixtures/endpoint/healthy.json') | ConvertFrom-Json
        (Test-EndpointState -State $state).ready | Should -BeTrue
    }

    It 'rejects partial installs and inactive extensions' {
        $state = Get-Content -Raw (Join-Path $script:root 'tests/fixtures/endpoint/partial-install.json') | ConvertFrom-Json
        $result = Test-EndpointState -State $state
        $result.ready | Should -BeFalse
        $result.failures | Should -Contain 'profile:tcc'
        $result.failures | Should -Contain 'system-extension:active'
    }

    It 'rejects stale endpoint evidence' {
        $state = Get-Content -Raw (Join-Path $script:root 'tests/fixtures/endpoint/healthy.json') | ConvertFrom-Json
        $state.lastCheckAgeMinutes = 1441
        (Test-EndpointState -State $state).failures | Should -Contain 'evidence:stale'
    }

    It 'retains private timestamped endpoint evidence instead of transient output' {
        $scriptText = Get-Content -Raw (Join-Path $script:root 'scripts/Test-SantaEndpoint.sh')
        $scriptText | Should -Match '\.azure/azd-santa/endpoint-evidence'
        $scriptText | Should -Match 'receipt\.txt'
        $scriptText | Should -Match 'SHA256SUMS'
        $scriptText | Should -Match 'umask 077'
        $scriptText | Should -Not -Match '/tmp/azd-santa'

        $workflow = Get-Content -Raw (Join-Path $script:root '.github/workflows/validate.yml')
        $workflow | Should -Match '/bin/zsh -n ./scripts/Test-SantaEndpoint\.sh'
        $workflow | Should -Match '/bin/bash -n ./scripts/live-response/Get-SantaHealth\.sh'
    }

    It 'provides a self-contained Defender Live Response health check' {
        $scriptText = Get-Content -Raw (Join-Path $script:root 'scripts/live-response/Get-SantaHealth.sh')
        $deployment = Get-Content -Raw (Join-Path $script:root 'docs/deployment.md')

        $scriptText | Should -Match '^#!/bin/bash'
        $scriptText | Should -Match '/usr/local/bin/santactl version'
        $scriptText | Should -Match '/usr/local/bin/santactl status'
        $scriptText | Should -Match '/usr/local/bin/santactl doctor'
        $scriptText | Should -Match '\[\+\] No configuration errors detected'
        $scriptText | Should -Match '\[\+\] Sync is disabled'
        $scriptText | Should -Match 'systemextensionsctl list com\.apple\.system_extension\.endpoint_security'
        $scriptText | Should -Match 'santa_extension_line'
        $scriptText | Should -Match 'Multiple Santa Endpoint Security extension rows'
        $scriptText | Should -Not -Match '\.azure|/tmp|sudo'
        $deployment | Should -Match 'Library\.Manage'
        $deployment | Should -Match 'Machine\.LiveResponse'
        $deployment | Should -Match 'run Get-SantaHealth\.sh'
    }

    It 'implements the documented first-match precedence' {
        Get-RulePrecedence CDHASH | Should -BeLessThan (Get-RulePrecedence BINARY)
        Get-RulePrecedence BINARY | Should -BeLessThan (Get-RulePrecedence SIGNINGID)
        Get-RulePrecedence SIGNINGID | Should -BeLessThan (Get-RulePrecedence CERTIFICATE)
        Get-RulePrecedence CERTIFICATE | Should -BeLessThan (Get-RulePrecedence TEAMID)
        { Get-RulePrecedence PATH } | Should -Throw '*Unsupported*'
    }
}

Describe 'Fixture sync adapter' {
    It 'deduplicates events and completes a paged clean sync' {
        $result = Invoke-SyncFixture -Path (Join-Path $script:root 'tests/fixtures/sync/clean-sync.json')
        $result.cleanSync | Should -BeTrue
        $result.uploadedEventCount | Should -Be 2
        $result.duplicateEventCount | Should -Be 1
        $result.appliedRuleCount | Should -Be 2
        $result.postflight | Should -Be 'succeeded'
    }

    It 'fails closed for an incompatible server protocol' {
        { Invoke-SyncFixture -Path (Join-Path $script:root 'tests/fixtures/sync/incompatible.json') } | Should -Throw '*Unsupported sync protocol*'
    }
}

Describe 'Organization selection for profile packaging' {
    BeforeAll {
        $fixtureRoot = New-Item -ItemType Directory -Path (Join-Path $TestDrive 'organization-fixture')
        $fixtureScripts = New-Item -ItemType Directory -Path (Join-Path $fixtureRoot 'scripts')
        foreach ($name in @('New-DeploymentPlan.ps1', 'New-SantaProfiles.ps1', 'Invoke-SantaIntuneProfiles.ps1', 'Santa.Template.psm1', 'Santa.ProviderPlan.psm1')) {
            Copy-Item -LiteralPath (Join-Path $script:root "scripts/$name") -Destination $fixtureScripts
        }
        Copy-Item -LiteralPath (Join-Path $script:root 'profiles') -Destination $fixtureRoot -Recurse
        $fixturePackage = New-Item -ItemType Directory -Path (Join-Path $fixtureRoot 'package')
        Copy-Item -LiteralPath (Join-Path $script:root 'package/santa.lock.json') -Destination $fixturePackage
        $publisherParameters = @{
            TenantId = '11111111-1111-4111-8111-111111111111'
            PilotGroupId = '22222222-2222-4222-8222-222222222222'
            ExpectedGroupDisplayName = 'Santa pilot'
            ExpectedDeviceName = 'Pilot-Mac'
            ExpectedAccount = 'pilot@example.invalid'
        }
    }

    It 'renders all five plan payloads and both profile sets for <scenario>' -ForEach @(
        @{ scenario = 'the documented setting alone'; azd = 'AZD & Company'; legacy = $null; explicit = $null; expected = 'AZD & Company' }
        @{ scenario = 'both environment settings'; azd = 'AZD & Company'; legacy = 'Legacy Corp'; explicit = $null; expected = 'AZD & Company' }
        @{ scenario = 'an explicit override'; azd = 'AZD & Company'; legacy = 'Legacy Corp'; explicit = 'Explicit Corp'; expected = 'Explicit Corp' }
        @{ scenario = 'the legacy fallback'; azd = $null; legacy = 'Legacy Corp'; explicit = $null; expected = 'Legacy Corp' }
        @{ scenario = 'the default'; azd = $null; legacy = $null; explicit = $null; expected = 'Contoso' }
    ) {
        $previousAzd = $env:AZD_SANTA_ORGANIZATION
        $previousLegacy = $env:SANTA_ORGANIZATION
        try {
            $env:AZD_SANTA_ORGANIZATION = $azd
            $env:SANTA_ORGANIZATION = $legacy
            $organizationParameters = @{}
            if ($null -ne $explicit) { $organizationParameters.Organization = $explicit }
            $planPath = Join-Path $fixtureRoot 'out/organization-plan.json'
            $renderedPath = Join-Path $fixtureRoot 'out/standalone-profiles'
            $expectedPath = Join-Path $fixtureRoot 'out/expected-profiles'
            $expectedProfiles = @(New-SantaProfileSet -Organization $expected -OutputPath $expectedPath)
            & (Join-Path $fixtureScripts 'New-DeploymentPlan.ps1') @organizationParameters -OutputPath $planPath | Out-Null
            & (Join-Path $fixtureScripts 'New-SantaProfiles.ps1') @organizationParameters -OutputPath $renderedPath
            $publisher = & (Join-Path $fixtureScripts 'Invoke-SantaIntuneProfiles.ps1') @publisherParameters @organizationParameters | ConvertFrom-Json
            $publisher.mode | Should -BeExactly 'what-if'
            $plan = Get-Content -LiteralPath $planPath -Raw | ConvertFrom-Json
            $plan.organization | Should -BeExactly $expected
            $profiles = @($plan.operations | Where-Object action -eq 'create-or-update-custom-profile')
            $profiles.Count | Should -Be 5
            $expectedNames = $expectedProfiles | ForEach-Object { Split-Path -Leaf $_ }
            $profiles.graph.body.payloadFileName | Should -Be $expectedNames
            foreach ($operation in $profiles) {
                $body = $operation.graph.body
                $name = $body.payloadFileName
                $published = @($publisher.profiles | Where-Object fileName -CEQ $name)
                $published.Count | Should -Be 1
                $body.displayName | Should -BeExactly $published[0].displayName
                $body.description | Should -BeExactly "[azd-santa:$($plan.release):$($published[0].id)] Template-owned Intune profile."
                $expectedBytes = [Convert]::ToHexString([IO.File]::ReadAllBytes((Join-Path $expectedPath $name)))
                [Convert]::ToHexString([Convert]::FromBase64String($body.payload)) | Should -BeExactly $expectedBytes -Because $name
                [Convert]::ToHexString([IO.File]::ReadAllBytes((Join-Path $renderedPath $name))) | Should -BeExactly $expectedBytes -Because $name
                [Convert]::ToHexString([IO.File]::ReadAllBytes((Join-Path $fixtureRoot "out/intune-profiles/$name"))) | Should -BeExactly $expectedBytes -Because $name
            }
        }
        finally {
            $env:AZD_SANTA_ORGANIZATION = $previousAzd
            $env:SANTA_ORGANIZATION = $previousLegacy
        }
    }
}

Describe 'Mutation boundary' {
    It 'uses only a tagged AZD orchestration resource group in Bicep' {
        $bicep = Get-Content -Raw (Join-Path $script:root 'infra/main.bicep')
        $parameters = Get-Content -Raw (Join-Path $script:root 'infra/main.parameters.json') | ConvertFrom-Json
        $bicep | Should -Match "targetScope = 'subscription'"
        $bicep | Should -Match 'Microsoft.Resources/resourceGroups'
        $bicep | Should -Not -Match 'virtualMachines|Microsoft.Web|Microsoft.Storage'
        $parameters.parameters.environmentName.value | Should -Be '${AZURE_ENV_NAME}'
        $parameters.parameters.location.value | Should -Be '${AZURE_LOCATION}'
    }

    It 'keeps the generated plan as what-if only' {
        & (Join-Path $script:root 'scripts/New-DeploymentPlan.ps1') -Organization 'Contoso' -OutputPath (Join-Path $TestDrive 'plan.json')
        $plan = Get-Content -Raw (Join-Path $TestDrive 'plan.json') | ConvertFrom-Json
        $plan.mode | Should -Be 'what-if'
        $plan.performsMutation | Should -BeFalse
        $plan.authorizationRequiredForApply | Should -BeTrue
        $healthEvidence = ($plan.operations | Where-Object action -eq 'verify-endpoint').evidence
        $healthEvidence | Should -Contain 'profiles status -type enrollment'
        $healthEvidence | Should -Not -Contain 'profiles show'
        $plan.packageVerification.state | Should -Be 'verified'
        $plan.packageVerification.uploadBlocked | Should -BeFalse
        (@($plan.operations | Where-Object action -eq 'create-upload-commit-required-pkg'))[0].order | Should -BeGreaterThan 60
        (@($plan.operations | Where-Object action -eq 'create-upload-commit-required-pkg'))[0].blocked | Should -BeFalse
        $plan.rollback.available | Should -BeFalse
        @($plan.cleanup.order) | Should -Be @(10,20,30,40,50)

        & (Join-Path $script:root 'scripts/New-DeploymentPlan.ps1') -Organization 'Contoso' `
            -PackagePath (Join-Path $TestDrive 'missing.pkg') `
            -PackageVerificationReceiptPath (Join-Path $TestDrive 'missing.json') `
            -OutputPath (Join-Path $TestDrive 'missing-plan.json')
        $missingPlan = Get-Content -Raw (Join-Path $TestDrive 'missing-plan.json') | ConvertFrom-Json
        $missingPlan.packageVerification.state | Should -Be 'missing'
        $missingPlan.packageVerification.uploadBlocked | Should -BeTrue
    }

    It 'uses explicit, azd, legacy and placeholder pilot group values in that order' {
        $previousAzd = $env:AZD_SANTA_PILOT_GROUP_ID
        $previousLegacy = $env:SANTA_PILOT_GROUP_ID
        $azdGroup = '11111111-1111-4111-8111-111111111111'
        $legacyGroup = '22222222-2222-4222-8222-222222222222'
        $explicitGroup = '33333333-3333-4333-8333-333333333333'
        $path = Join-Path $TestDrive 'pilot-group-plan.json'
        try {
            foreach ($case in @(
                @{ azd = $azdGroup; legacy = $legacyGroup; args = @{ PilotGroupId = $explicitGroup }; expected = $explicitGroup }
                @{ azd = $azdGroup; legacy = $legacyGroup; args = @{}; expected = $azdGroup }
                @{ azd = $null; legacy = $legacyGroup; args = @{}; expected = $legacyGroup }
                @{ azd = $null; legacy = $null; args = @{}; expected = '00000000-0000-0000-0000-000000000000' }
            )) {
                $env:AZD_SANTA_PILOT_GROUP_ID = $case.azd
                $env:SANTA_PILOT_GROUP_ID = $case.legacy
                $selection = $case.args
                & (Join-Path $script:root 'scripts/New-DeploymentPlan.ps1') @selection -OutputPath $path | Out-Null
                $plan = Get-Content -Raw $path | ConvertFrom-Json
                $plan.pilotGroupId | Should -BeExactly $case.expected
                ($plan.operations | Where-Object action -eq 'assign-pilot-group').targetGroupId | Should -BeExactly $case.expected
            }
        }
        finally {
            $env:AZD_SANTA_PILOT_GROUP_ID = $previousAzd
            $env:SANTA_PILOT_GROUP_ID = $previousLegacy
        }
    }

    It 'keeps the Intune apply script guarded and free of device-code fallback' {
        $scriptText = Get-Content -Raw (Join-Path $script:root 'scripts/Invoke-SantaIntuneProfiles.ps1')
        $scriptText | Should -Match 'if \(-not \$Apply\)'
        $scriptText | Should -Match 'ShouldProcess'
        $scriptText | Should -Not -Match 'UseDevice(Code|Authentication)'
        $scriptText | Should -Match 'exactly one member'
        $scriptText | Should -Match 'assignment outside the authorized pilot group'
        $scriptText | Should -Match 'status = ''unknown'''
        $scriptText | Should -Match 'ExpectedDeviceName'
        $scriptText | Should -Match 'AllowProfileUpdate'
        $scriptText | Should -Match 'No Intune changes were made'
        $scriptText | Should -Match "-not \`$item.assigned -or \`$action -eq 'update'"
    }

    It 'builds cleanup only from exact receipt object IDs in reverse profile order' {
        $receiptPath = Join-Path $script:root 'tests/fixtures/intune/profile-receipt.json'
        $plan = Get-SantaProfileCleanupPlan -ReceiptPath $receiptPath
        $plan.performsMutation | Should -BeFalse
        @($plan.operations.profileId) | Should -Be @('notifications','configuration','service-management','tcc','system-extension')
        @($plan.operations.objectId | Sort-Object -Unique).Count | Should -Be 5
        @($plan.operations.assignmentGroupId | Sort-Object -Unique) | Should -Be @('22222222-2222-4222-8222-222222222222')
    }

    It 'rejects cleanup scope drift and package-present teardown' {
        $receipt = Get-Content -Raw (Join-Path $script:root 'tests/fixtures/intune/profile-receipt.json') | ConvertFrom-Json
        $receipt.profiles[0].assignmentGroupId = '44444444-4444-4444-8444-444444444444'
        $scopePath = Join-Path $TestDrive 'scope-drift-receipt.json'
        $receipt | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $scopePath
        { Get-SantaProfileCleanupPlan -ReceiptPath $scopePath } | Should -Throw '*outside the recorded pilot group*'

        $receipt = Get-Content -Raw (Join-Path $script:root 'tests/fixtures/intune/profile-receipt.json') | ConvertFrom-Json
        $receipt.package.status = 'installed'
        $packagePath = Join-Path $TestDrive 'package-present-receipt.json'
        $receipt | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $packagePath
        { Get-SantaProfileCleanupPlan -ReceiptPath $packagePath } | Should -Throw '*Package cleanup and endpoint removal evidence*'

        $receipt.package.status = 'unknown'
        $receipt | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $packagePath
        { Get-SantaProfileCleanupPlan -ReceiptPath $packagePath } | Should -Throw '*Package cleanup and endpoint removal evidence*'
    }

    It 'separates exact assignment proof from missing pilot-device configuration states' {
        $state = Get-Content -Raw (Join-Path $script:root 'tests/fixtures/intune/profile-status-zero.json') | ConvertFrom-Json
        $result = Test-SantaIntuneProfileReport -State $state
        $result.assignmentProven | Should -BeTrue
        $result.pilotDeviceBound | Should -BeTrue
        $result.pilotDeviceConfigurationStateCount | Should -Be 0
        $result.profileStatusRowCount | Should -Be 0
        $result.requiredProfilesDelivered | Should -BeFalse
        $result.deliveryReadiness | Should -BeFalse
    }

    It 'accepts a successful exact-device state for every required profile' {
        $state = Get-Content -Raw (Join-Path $script:root 'tests/fixtures/intune/profile-status-success.json') | ConvertFrom-Json
        $result = Test-SantaIntuneProfileReport -State $state
        $result.assignmentProven | Should -BeTrue
        $result.pilotDeviceBound | Should -BeTrue
        $result.pilotDeviceConfigurationStateCount | Should -Be 4
        $result.profileStatusRowCount | Should -Be 4
        $result.requiredProfilesDelivered | Should -BeTrue
        $result.deliveryReadiness | Should -BeTrue
    }

    It 'rejects stale or foreign per-device status after a profile update' {
        $state = Get-Content -Raw (Join-Path $script:root 'tests/fixtures/intune/profile-status-success.json') | ConvertFrom-Json
        $state.profiles[3].lastModifiedDateTime = '2026-09-21T19:56:00Z'
        $state.profiles[0].deviceStatuses[0].id = 'mock_33333333-3333-4333-8333-333333333331_88888888-8888-4888-8888-888888888888'
        $result = Test-SantaIntuneProfileReport -State $state
        $result.deliveryReadiness | Should -BeFalse
        $result.failures | Should -Contain 'profile:configuration:fresh-device-status'
        $result.failures | Should -Contain 'profile:system-extension:fresh-device-status'
    }

    It 'rejects foreign assignment, failed exact-device state, and missing exact-device state' {
        $state = Get-Content -Raw (Join-Path $script:root 'tests/fixtures/intune/profile-status-success.json') | ConvertFrom-Json
        $state.profiles[0].assignment.groupIds += '44444444-4444-4444-8444-444444444444'
        $state.profiles[0].assignment.exactPilotOnly = $false
        $state.pilotDevice.configurationStates[1].state = 'failed'
        $state.pilotDevice.configurationStates = @($state.pilotDevice.configurationStates | Where-Object id -ne '33333333-3333-4333-8333-333333333333')
        $result = Test-SantaIntuneProfileReport -State $state
        $result.assignmentProven | Should -BeFalse
        $result.requiredProfilesDelivered | Should -BeFalse
        $result.deliveryReadiness | Should -BeFalse
        $result.failures | Should -Contain 'profile:system-extension:assignment'
        $result.failures | Should -Contain 'profile:tcc:failed'
        $result.failures | Should -Contain 'profile:service-management:pilot-device-state'
    }

    It 'rejects a report whose pilot group and managed-device chain do not bind' {
        $state = Get-Content -Raw (Join-Path $script:root 'tests/fixtures/intune/profile-status-success.json') | ConvertFrom-Json
        $state.pilotDevice.entraObjectId = '88888888-8888-4888-8888-888888888888'
        $result = Test-SantaIntuneProfileReport -State $state
        $result.pilotDeviceBound | Should -BeFalse
        $result.deliveryReadiness | Should -BeFalse
        $result.failures | Should -Contain 'pilot-device:binding'
    }

    It 'keeps the status collector read-only and free of device-code fallback' {
        $scriptText = Get-Content -Raw (Join-Path $script:root 'scripts/Get-SantaIntuneProfileStatus.ps1')
        $scriptText | Should -Match "DeviceManagementConfiguration.Read.All"
        $scriptText | Should -Match "DeviceManagementManagedDevices.Read.All"
        $scriptText | Should -Not -Match "(?i)-Method\s+(POST|PATCH|DELETE)|syncDevice|UseDevice(Code|Authentication)"
    }

    It 'includes a pilot status from the second Graph page in readiness evidence' {
        $path = Join-Path $script:root 'scripts/Get-SantaIntuneProfileStatus.ps1'
        $tokens = $null
        $errors = $null
        $ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
        $errors | Should -BeNullOrEmpty
        $collector = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-SantaDeviceStatuses' }, $true)
        $collector | Should -Not -BeNullOrEmpty
        & {
            Set-StrictMode -Version Latest
            . ([scriptblock]::Create($collector.Extent.Text))
            $profileId = '33333333-3333-4333-8333-333333333331'
            $deviceId = '77777777-7777-4777-8777-777777777777'
            $script:statusUris = [System.Collections.Generic.List[string]]::new()
            function Invoke-GraphRead {
                param([string] $Uri)
                $script:statusUris.Add($Uri)
                if ($script:statusUris.Count -eq 1) {
                    return [pscustomobject]@{
                        value = @([pscustomobject]@{ id = 'other-device'; deviceDisplayName = 'Other Mac'; status = 'succeeded'; lastReportedDateTime = '2026-09-21T19:55:00Z' })
                        '@odata.nextLink' = "https://graph.microsoft.us/v1.0/deviceManagement/deviceConfigurations/$profileId/deviceStatuses?`$skiptoken=second"
                    }
                }
                return [pscustomobject]@{
                    value = @([pscustomobject]@{ id = "mock_${profileId}_$deviceId"; deviceDisplayName = 'Pilot-Mac'; status = 'succeeded'; lastReportedDateTime = '2026-09-21T19:55:00Z' })
                }
            }
            $rows = @(Get-SantaDeviceStatuses -ObjectId $profileId -GraphBaseUri 'https://graph.microsoft.us')
            $rows.Count | Should -Be 2
            $script:statusUris[0] | Should -Be ('/v1.0/deviceManagement/deviceConfigurations/{0}/deviceStatuses?$top=100' -f $profileId)
            $script:statusUris[1] | Should -Match 'graph.microsoft.us/v1.0/.+skiptoken=second'
            $state = Get-Content -Raw (Join-Path $script:root 'tests/fixtures/intune/profile-status-success.json') | ConvertFrom-Json
            $state.profiles[0].deviceStatuses = $rows
            (Test-SantaIntuneProfileReport -State $state).deliveryReadiness | Should -BeTrue
        }
    }

    It 'rejects an off-Graph device-status continuation before making a second request' {
        $path = Join-Path $script:root 'scripts/Get-SantaIntuneProfileStatus.ps1'
        $tokens = $null
        $errors = $null
        $ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
        $collector = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-SantaDeviceStatuses' }, $true)
        & {
            . ([scriptblock]::Create($collector.Extent.Text))
            $script:statusRequestCount = 0
            function Invoke-GraphRead {
                param([string] $Uri)
                $script:statusRequestCount++
                return [pscustomobject]@{ value = @(); '@odata.nextLink' = 'https://example.invalid/steal' }
            }
            { Get-SantaDeviceStatuses -ObjectId '33333333-3333-4333-8333-333333333331' -GraphBaseUri 'https://graph.microsoft.com' } | Should -Throw '*outside the expected Graph collection*'
            $script:statusRequestCount | Should -Be 1
        }
    }

    It 'rejects a device-status continuation cycle without writing partial evidence' {
        $path = Join-Path $script:root 'scripts/Get-SantaIntuneProfileStatus.ps1'
        $tokens = $null
        $errors = $null
        $ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
        $collector = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-SantaDeviceStatuses' }, $true)
        & {
            . ([scriptblock]::Create($collector.Extent.Text))
            $script:statusRequestCount = 0
            function Invoke-GraphRead {
                param([string] $Uri)
                $script:statusRequestCount++
                return [pscustomobject]@{
                    value = @()
                    '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/deviceManagement/deviceConfigurations/33333333-3333-4333-8333-333333333331/deviceStatuses?$skiptoken=same'
                }
            }
            { Get-SantaDeviceStatuses -ObjectId '33333333-3333-4333-8333-333333333331' -GraphBaseUri 'https://graph.microsoft.com' } | Should -Throw '*cycled*'
            $script:statusRequestCount | Should -Be 2
        }
    }
}

Describe 'Provider-neutral evidence contracts' {
    It 'validates the same event, candidate, and rule artifacts for every Git provider' {
        foreach ($name in 'event','candidate','rule') {
            $fixture = Get-Content -Raw (Join-Path $script:root "tests/fixtures/contracts/$name.json")
            $fixture | Test-Json -SchemaFile (Join-Path $script:root "schemas/$name.schema.json") -ErrorAction Stop | Should -BeTrue
        }
    }

    It 'rejects an unrecorded or malformed approval' {
        $rule = Get-Content -Raw (Join-Path $script:root 'tests/fixtures/contracts/rule.json') | ConvertFrom-Json
        $rule.approval.reviewedCommit = 'not-a-commit'
        ($rule | ConvertTo-Json -Depth 20) | Test-Json -SchemaFile (Join-Path $script:root 'schemas/rule.schema.json') -ErrorAction SilentlyContinue | Should -BeFalse
    }

    It 'validates Intune profile status fixtures against the report schema' {
        foreach ($name in 'profile-status-zero','profile-status-success') {
            $fixture = Get-Content -Raw (Join-Path $script:root "tests/fixtures/intune/$name.json")
            $fixture | Test-Json -SchemaFile (Join-Path $script:root 'schemas/intune-profile-status.schema.json') -ErrorAction Stop | Should -BeTrue
        }
    }
}

Describe 'Cached Graph boundary for the Intune entry points' {
    It 'validates the cached context here: <Name>' -ForEach @(
        @{ Name = 'Get-SantaIntuneHealthStatus'; Scope = 'Process' }
        @{ Name = 'Get-SantaIntuneProfileStatus'; Scope = '\$GraphContextScope' }
        @{ Name = 'Invoke-SantaIntunePackage'; Scope = 'Process' }
        @{ Name = 'Invoke-SantaIntuneProfiles'; Scope = '\$GraphContextScope' }
        @{ Name = 'Publish-SantaIntuneHealthScript'; Scope = 'Process' }
    ) {
        $path = Join-Path $script:root "scripts/$Name.ps1"
        $tokens = $null
        $errors = $null
        $scriptAst = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
        $errors.Count | Should -Be 0
        $commands = $scriptAst.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true)
        $names = @($commands | ForEach-Object GetCommandName)
        $names | Should -Not -Contain 'Connect-MgGraph'
        $names | Should -Not -Contain 'Disconnect-MgGraph'
        $names | Should -Not -Contain 'Set-MgGraphOption'
        $guard = @($commands | Where-Object { $_.GetCommandName() -eq 'Get-SantaGraphSession' })
        $guard.Count | Should -Be 1
        $guard[0].Extent.Text | Should -Match "-ContextScope ${Scope}(?:\s|$)"
        $guard[0].Extent.Text | Should -Match '-GraphClientId \$GraphClientId'
        $guard[0].Extent.Text | Should -Match '-AllowGraphReauthentication:\$AllowGraphReauthentication'
        if ($Name -match '^(Invoke|Publish)-') {
            $scriptAst.Extent.Text.IndexOf('if (-not $Apply)') | Should -BeLessThan $guard[0].Extent.StartOffset
        }
    }

    It 'uses one process-scoped context for mixed-workload postprovision' {
        $post = Get-Content -Raw (Join-Path $script:root 'scripts/Post-Provision.ps1')
        $post | Should -Match '\$profileGraphScope = if \(\$deployPackage -or \$publishIntune\) \{ ''Process'' \} else \{ ''CurrentUser'' \}'
        ([regex]::Matches($post, '-GraphContextScope \$profileGraphScope')).Count | Should -Be 2
    }
}

Describe 'Guarded Intune package apply' {
    It 'has an explicit apply boundary and no device-code authentication fallback' {
        $scriptText = Get-Content -Raw (Join-Path $script:root 'scripts/Invoke-SantaIntunePackage.ps1')
        $scriptText | Should -Match '\[switch\]\s+\$Apply'
        $scriptText | Should -Match 'SupportsShouldProcess'
        $scriptText | Should -Not -Match '847b5907|2b2c6016|C02GF7BBQ6L4|nathan@sharemylabs'
        $scriptText | Should -Not -Match '(?i)UseDevice(Code|Authentication)|DeviceCodeCredential'
    }

    It 'requires verified bytes, exact-device readiness, publication, and assignment read-back' {
        $scriptText = Get-Content -Raw (Join-Path $script:root 'scripts/Invoke-SantaIntunePackage.ps1')
        $scriptText | Should -Match 'Test-SantaPackageVerificationReceipt'
        $scriptText | Should -Match 'summary\.deliveryReadiness'
        $scriptText | Should -Match "publishingState -ne 'published'"
        $scriptText | Should -Match 'Assignment read-back did not match the exact required pilot target'
        $scriptText | Should -Match 'verified-existing'
        $scriptText | Should -Match 'Test-ExactRequiredAssignment'
    }
}

Describe 'Managed endpoint health channels' {
    It 'keeps the remote profile diagnostic read-only and scoped to Santa identifiers' {
        $diagnostic = Get-Content -Raw (Join-Path $script:root 'scripts/live-response/Get-SantaProfileState.sh')
        $diagnostic | Should -Match 'profiles show -type configuration'
        $diagnostic | Should -Match '6E70B113-0DD0-4A3D-8A8B-43BC077071ED'
        $diagnostic | Should -Not -Match 'profiles (install|remove)|systemextensionsctl (reset|uninstall)'
    }

    It 'uses the consented legacy Defender audience and exact-machine Live Response binding' {
        $publisher = Get-Content -Raw (Join-Path $script:root 'scripts/Publish-SantaLiveResponseScript.ps1')
        $runner = Get-Content -Raw (Join-Path $script:root 'scripts/Invoke-SantaLiveResponseHealth.ps1')

        $publisher | Should -Match "get-access-token --resource 'https://api\.securitycenter\.microsoft\.com'"
        $publisher | Should -Match 'managed by azd-santa'
        $runner | Should -Match 'runliveresponse'
        $runner | Should -Match 'GetLiveResponseResultDownloadLink'
        $runner | Should -Match 'ExpectedMachineName'
        $runner | Should -Not -Match 'UseDevice(Code|Authentication)|DeviceCodeCredential'
    }

    It 'publishes the same health artifact to an exact Intune pilot group' {
        $publisher = Get-Content -Raw (Join-Path $script:root 'scripts/Publish-SantaIntuneHealthScript.ps1')
        $publisher | Should -Match 'deviceManagement/deviceShellScripts'
        $publisher | Should -Match 'deviceManagementScriptAssignment'
        $publisher | Should -Match 'groupAssignmentTarget'
        $publisher | Should -Match '\$expand=groupAssignments,assignments'
        $publisher | Should -Match 'Pilot group is not the exact one-device macOS target'
        $publisher | Should -Match "runAsAccount = 'system'"
        $publisher | Should -Not -Match 'UseDevice(Code|Authentication)|DeviceCodeCredential'
    }

    It 'wires opt-in Intune publication and Live Response execution into azd postprovision' {
        $azure = Get-Content -Raw (Join-Path $script:root 'azure.yaml')
        $post = Get-Content -Raw (Join-Path $script:root 'scripts/Post-Provision.ps1')
        $azure | Should -Match 'postprovision:'
        $postHooks = ($azure -split '(?m)^  postprovision:\s*$')[1]
        $postScripts = [regex]::Matches($postHooks, '(?m)^      run: (\./scripts/[^\r\n]+)') |
            ForEach-Object { $_.Groups[1].Value }
        @($postScripts) | Should -Be @('./scripts/New-DeploymentPlan.ps1', './scripts/Test-SantaTemplate.ps1', './scripts/Post-Provision.ps1')
        [regex]::Matches($postHooks, '(?m)^      continueOnError: false$').Count | Should -Be 3
        $post | Should -Match 'AZD_SANTA_DEPLOY_INTUNE_HEALTH_SCRIPT'
        $post | Should -Match '-ReuseReceipt -Apply'
        $post | Should -Match 'AZD_SANTA_DEPLOY_INTUNE_PROFILES'
        $post | Should -Match 'AZD_SANTA_DEPLOY_INTUNE_PACKAGE'
        $post | Should -Match 'AZD_SANTA_PUBLISH_LIVE_RESPONSE_LIBRARY'
        $post | Should -Match 'AZD_SANTA_RUN_LIVE_RESPONSE_HEALTH'
        $post | Should -Match 'AZD_SANTA_MDE_MACHINE_ID'
    }

    It 'collects Intune execution from the bound pilot device with read-only Graph calls' {
        $collector = Get-Content -Raw (Join-Path $script:root 'scripts/Get-SantaIntuneHealthStatus.ps1')
        $collector | Should -Match 'deviceRunStates'
        $collector | Should -Match 'managedDeviceId'
        $collector | Should -Match 'lastModifiedDateTime'
        $collector | Should -Not -Match '(?i)-Method\s+(POST|PATCH|DELETE)|UseDevice(Code|Authentication)|DeviceCodeCredential'
    }
}
