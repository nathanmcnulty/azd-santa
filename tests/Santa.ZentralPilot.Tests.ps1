#Requires -Version 7.6
Describe 'Zentral pilot orchestration' {
    BeforeAll {
        $source = Split-Path -Parent $PSScriptRoot
        $root = Join-Path $TestDrive 'repo'
        $scripts = New-Item -ItemType Directory "$root/scripts" -Force
        foreach ($folder in 'schemas','package') {
            New-Item -ItemType Directory "$root/$folder" | Out-Null
        }
        Copy-Item "$source/schemas/intune-profile-*.schema.json" "$root/schemas"
        Copy-Item "$source/package/santa.lock.json" "$root/package"
        $pilot = "$scripts/Invoke-SantaZentralPilot.ps1"
        Copy-Item "$source/scripts/Invoke-SantaZentralPilot.ps1" $pilot
        # Retain the public parameter contracts only. Neither real command body runs.
        foreach ($name in 'Get-SantaProviderProfilePlan','Invoke-SantaIntuneSyncProfile') {
            $params = (Get-Command "$source/scripts/$name.ps1").ScriptBlock.Ast.ParamBlock.Extent.Text
            $params, '$calls.Add($PSBoundParameters)' | Set-Content "$scripts/$name.ps1"
        }
        Add-Content "$scripts/Get-SantaProviderProfilePlan.ps1" '''{"state":"draft","extra":"omit"}'''
        Add-Content "$scripts/Invoke-SantaIntuneSyncProfile.ps1" '[pscustomobject]@{target=@{groupName="pilot"};currentProfileSha256="a"*64}'
        $direct = New-Item -ItemType Directory "$root/.azure/azd-santa" -Force
        $privatePath = (New-Item -ItemType Directory "$TestDrive/private").FullName
        if (-not $IsWindows) { [IO.File]::SetUnixFileMode($privatePath, [IO.UnixFileMode]448) }
        $origin = 'https://pilot.example.invalid'
    }
    BeforeEach {
        $calls = [Collections.Generic.List[object]]::new()
        # Isolate TestDrive from any Git markers above the temporary fixture.
        Mock Test-Path { $LiteralPath[0].StartsWith($TestDrive) -and [IO.Path]::Exists($LiteralPath[0]) }
        $status = Get-Content "$PSScriptRoot/fixtures/intune/profile-status-success.json" -Raw | ConvertFrom-Json -DateKind String
        $receipt = Get-Content "$PSScriptRoot/fixtures/intune/profile-receipt.json" -Raw | ConvertFrom-Json -AsHashtable
        $receipt.pilotGroup.memberId = $status.pilotDevice.entraObjectId
        $receipt.pilotGroup.memberDisplayName = $status.pilotDevice.deviceName
        $common = @{TenantId=$status.tenantId;ExpectedAccount=$status.account;ExpectedDeviceName=$status.pilotDevice.deviceName
            PrivateDirectory=$privatePath;Confirm=$false}
        $receipt | ConvertTo-Json -Depth 10 | Set-Content "$direct/intune-profiles-receipt.json"
        $status | ConvertTo-Json -Depth 10 | Set-Content "$direct/intune-profile-status.json"
    }
    It 'inspects the exact direct pilot and applies once with the returned hash and no rotation' {
        $preview = & $pilot @common
        $calls[0].Action | Should -Be Inspect
        $calls[0].Keys | Should -Not -Contain CheckpointPath
        $calls[0].ExpectedDeviceObjectId | Should -Be $status.pilotDevice.entraObjectId
        $calls[0].ExpectedDeviceId | Should -Be $status.pilotDevice.aadDeviceId
        $calls[0].ExpectedGroupId | Should -Be $status.pilotGroup.id
        $calls[0].ExpectedConfigurationObjectId | Should -Be $status.profiles[3].objectId
        & $pilot @common -Action Apply -ExpectedSyncOrigin $origin -ExpectedCurrentProfileSha256 $preview.currentProfileSha256
        $calls.Count | Should -Be 2
        $calls[1].RequireUnsynced | Should -BeTrue
        $calls[1].ExpectedCurrentProfileSha256 | Should -Be ('a'*64)
        $calls[1].ExpectedSyncOrigin | Should -Be $origin
        $calls[1].CheckpointPath | Should -Be (Join-Path $privatePath 'change.json')
    }
    It 'connects after inspecting and uses the observed source hash exactly once' {
        & $pilot @common -Action Connect -ExpectedSyncOrigin $origin -WhatIf
        $calls.Count | Should -Be 1
        $calls[0].Action | Should -Be Inspect
        $calls.Clear()
        $null = & $pilot @common -Action Connect -ExpectedSyncOrigin $origin
        $calls.Count | Should -Be 3
        $calls[0].Action | Should -Be Inspect
        $calls[1].PrepareZentralReview | Should -BeTrue
        $calls[2].Action | Should -Be Apply
        $calls[2].RequireUnsynced | Should -BeTrue
        $calls[2].ExpectedCurrentProfileSha256 | Should -BeExactly ('a'*64)
    }
    It 'prepares only offline from the named environment and limits output' {
        $envDir = New-Item -ItemType Directory "$root/.azure/lab" -Force
        Copy-Item "$direct/intune-profile-status.json" "$envDir/santa-intune-profile-status.json"
        Copy-Item "$direct/intune-profiles-receipt.json" "$envDir/santa-intune-profiles-receipt.json"
        $result = & $pilot @common -EnvironmentName lab -Action Prepare -ExpectedSyncOrigin $origin
        $result.state | Should -Be draft
        $result.PSObject.Properties.Name | Should -Not -Contain extra
        $calls.Count | Should -Be 1
        $calls[0].PrepareZentralReview | Should -BeTrue
        $calls[0].EnablePlanning | Should -BeTrue
        $calls[0].ExpectedSyncOrigin | Should -Be $origin
        $calls[0].OwnedReceiptPath | Should -Be (Join-Path $envDir 'santa-intune-profiles-receipt.json')
        $calls[0].ProviderProfilePath | Should -Be (Join-Path $privatePath 'export.mobileconfig')
        $calls[0].ReviewEvidencePath | Should -Be (Join-Path $privatePath 'review.txt')
        $calls[0].QualificationPath | Should -Be (Join-Path $privatePath 'qualification.json')
    }
    It '<_> uses the checkpoint without provider inputs' -ForEach 'Observe','Restore' {
        & $pilot @common -Action $_
        $calls.Count | Should -Be 1
        $calls[0].CheckpointPath | Should -Be (Join-Path $privatePath 'change.json')
        foreach ($key in 'ProviderProfilePath','ReviewEvidencePath','QualificationPath','ExpectedSyncOrigin','RequireUnsynced') {
            $calls[0].Keys | Should -Not -Contain $key
        }
    }
    It 'honors WhatIf for all writes' {
        foreach ($action in 'Prepare','Apply','Restore') {
            & $pilot @common -Action $action -ExpectedSyncOrigin $origin -ExpectedCurrentProfileSha256 ('a'*64) -WhatIf
        }
        $calls.Count | Should -Be 0
    }
    It 'requires independent origin and apply digest' {
        { & $pilot @common -Action Prepare } | Should -Throw
        { & $pilot @common -Action Apply -ExpectedCurrentProfileSha256 ('a'*64) } | Should -Throw
        { & $pilot @common -Action Apply -ExpectedSyncOrigin $origin } | Should -Throw
        $calls.Count | Should -Be 0
    }
    It 'rejects <_> before either command runs' -ForEach 'tenant','account','device','release','member','staged','os','configuration','assignment','duplicate','empty','statusSchema','receiptSchema','relative','git' {
        switch ($_) {
            tenant { $common.TenantId = [guid]::NewGuid() }
            account { $common.ExpectedAccount = 'other@example.invalid' }
            device { $common.ExpectedDeviceName = 'other' }
            release { $receipt.release = $status.release = 'stale' }
            member { $receipt.pilotGroup.memberId = $status.pilotDevice.aadDeviceId }
            staged { $receipt.pilotGroup.staged = $true }
            os { $receipt.pilotGroup.operatingSystem = 'Windows' }
            configuration { $receipt.profiles[3].objectId = [guid]::NewGuid().ToString() }
            assignment { $status.profiles[3].assignment.groupIds += [guid]::NewGuid().ToString() }
            duplicate { $receipt.profiles[0] = $receipt.profiles[3] }
            empty { $status.pilotDevice.aadDeviceId = [guid]::Empty.ToString() }
            statusSchema { $status.performsMutation = $true }
            receiptSchema { $receipt.Remove('package') }
            relative { $common.PrivateDirectory = '.' }
            git { New-Item -ItemType File "$privatePath/.git" | Out-Null }
        }
        $receipt | ConvertTo-Json -Depth 10 | Set-Content "$direct/intune-profiles-receipt.json"
        $status | ConvertTo-Json -Depth 10 | Set-Content "$direct/intune-profile-status.json"
        { & $pilot @common } | Should -Throw
        $calls.Count | Should -Be 0
    }
}
