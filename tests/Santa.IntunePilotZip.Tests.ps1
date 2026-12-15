#Requires -Version 7.6
Describe 'Offline Intune-only pilot ZIP' {
    BeforeAll {
        $root = Split-Path -Parent $PSScriptRoot
        $builder = Join-Path $root 'scripts/New-SantaIntunePilotZip.ps1'
        $name = "pilot-test-$([guid]::NewGuid().ToString('N')).zip"
        $gitConfig = $env:GIT_CONFIG_PARAMETERS
        try {
            $env:GIT_CONFIG_PARAMETERS = "$gitConfig 'core.autocrlf=true'".Trim()
            $build = & $builder -Name $name
        } finally { $env:GIT_CONFIG_PARAMETERS = $gitConfig }
        $scratch = Join-Path $root "out/$name-extracted"
        [IO.Compression.ZipFile]::ExtractToDirectory($build.Path, $scratch)
        $statusPath = Join-Path $scratch '.azure/azd-santa/intune-profile-status.json'
        $status = Get-Content (Join-Path $PSScriptRoot 'fixtures/intune/profile-status-success.json') -Raw | ConvertFrom-Json -DateKind String
        $target = @{
            TenantId = $status.tenantId
            PilotGroupId = $status.pilotGroup.id
            ExpectedDeviceName = $status.pilotDevice.deviceName
            ExpectedAccount = $status.account
        }
        function Connect-MgGraph { throw 'Unexpected Graph authentication' }
        function Invoke-MgGraphRequest { throw 'Unexpected Graph request' }
    }

    AfterAll {
        if ($scratch) { Remove-Item -LiteralPath $scratch -Recurse -Force }
        if ($build) { Remove-Item -LiteralPath $build.Path -Force }
    }

    It 'extracts a standalone guide and keeps existing output intact' {
        $guide = Get-Content -LiteralPath (Join-Path $scratch 'START-HERE.md') -Raw
        $guide | Should -Match '(?m)^## Intune-only Monitor pilot$'
        $guide | Should -Not -Match 'optional azd lifecycle'
        $guide | Should -Match '(?m)^\| Apply prerequisite profiles \| .*DeviceManagementConfiguration\.ReadWrite\.All'
        $guide | Should -Match '(?m)^\| Read exact-device profile status \| .*DeviceManagementConfiguration\.Read\.All'
        $guide | Should -Match '(?m)^\| Publish the PKG \| .*DeviceManagementApps\.ReadWrite\.All'
        $guide | Should -Match 'SantaGraph.SilentReuseUnavailable'
        $guide | Should -Match 'Invoke-SantaIntuneProfiles\.ps1 .* -GraphContextScope Process -Apply -AllowGraphReauthentication'
        $guide | Should -Match 'Get-SantaIntuneProfileStatus\.ps1 .* -GraphContextScope Process -AllowGraphReauthentication'
        $guide | Should -Match 'one content version with no\s+staged file'
        $guide | Should -Match 'already a staged file, more than one content version'
        @(Get-ChildItem -LiteralPath $scratch -Force -Name | Sort-Object) | Should -Be @(
            'LICENSE', 'package', 'profiles', 'schemas', 'scripts', 'START-HERE.md', 'third_party', 'THIRD_PARTY_NOTICES.md'
        )
        { & $builder -Name $name } | Should -Throw '*Output already exists*'
        (Get-FileHash -LiteralPath $build.Path).Hash | Should -Be $build.SHA256
    }

    It 'extracts the exact committed blob bytes with core.autocrlf enabled' {
        $archive = [IO.Compression.ZipFile]::OpenRead($build.Path)
        try {
            $archive.Entries.Count | Should -Be 28
            foreach ($entry in $archive.Entries) {
                $entry.LastWriteTime.DateTime | Should -Be ([datetime]'1980-01-01')
                if ($entry.FullName -ceq 'START-HERE.md') { continue }
                $expected = & git -C $root rev-parse --verify "$($build.Commit):$($entry.FullName)"
                $LASTEXITCODE | Should -Be 0
                $actual = & git -C $root hash-object --no-filters -- (Join-Path $scratch $entry.FullName)
                $LASTEXITCODE | Should -Be 0
                $actual | Should -BeExactly $expected -Because $entry.FullName
            }
        } finally { $archive.Dispose() }
    }

    It 'runs both guide previews from the extracted root and gates the package on default readiness' {
        Push-Location -LiteralPath $scratch
        try {
            $profiles = ./scripts/Invoke-SantaIntuneProfiles.ps1 @target -ExpectedGroupDisplayName $status.pilotGroup.displayName -Organization 'Example Corp' | ConvertFrom-Json
            $profiles.mode | Should -Be 'what-if'
            @($profiles.profiles).Count | Should -Be 5
            Get-Content -LiteralPath 'out/intune-profiles/40-configuration.mobileconfig' -Raw | Should -Match '<key>ClientMode</key><integer>1</integer>'

            { ./scripts/Invoke-SantaIntunePackage.ps1 @target -ExpectedPilotGroupName $status.pilotGroup.displayName } |
                Should -Throw '*intune-profile-status.json*'
            New-Item -ItemType Directory -Path (Split-Path -Parent $statusPath) -Force | Out-Null
            $status.collectedAt = [DateTimeOffset]::UtcNow.ToString('o')
            $status | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $statusPath
            $preview = ./scripts/Invoke-SantaIntunePackage.ps1 @target -ExpectedPilotGroupName $status.pilotGroup.displayName 6>&1
            [string]$preview | Should -Match 'WHAT-IF: would upload .* assign it as Required only'
            @(Get-ChildItem -LiteralPath '.azure/azd-santa' -Name) | Should -Be @('intune-profile-status.json')
        } finally { Pop-Location }
    }
}
