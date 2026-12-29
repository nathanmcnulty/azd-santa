#Requires -Version 7.6
Describe 'Disposable Entra registration' -Skip:$IsWindows {
    BeforeAll {
        $vm = "$PSScriptRoot/../experiments/vm"
        Copy-Item "$vm/Invoke-SantaZentralServer.ps1" $TestDrive
        $command = "$TestDrive/Invoke-SantaZentralIdentity.ps1"
        # Keep all configuration (including the synthetic credential) inside TestDrive.
        (Get-Content "$vm/Invoke-SantaZentralIdentity.ps1" -Raw).Replace('$HOME','$TestDrive') | Set-Content $command
        function Get-MgContext {
            @{Account=$argsForSetup.ExpectedAccount; TenantId=$directoryTenant; AuthType='Delegated'; Environment='Global'
              Scopes=@('Application.ReadWrite.All','AppRoleAssignment.ReadWrite.All','DelegatedPermissionGrant.ReadWrite.All') + $extraScopes}
        }
        function Get-MgRequestContext { @{MaxRetry=$retries;ClientTimeout=[TimeSpan]::FromSeconds(30)} }
        function Invoke-MgGraphRequest($Method,$Uri,$Body) {
            $log.Add("$Method $Uri")
            if ($Method -eq 'DELETE' -or $Uri.EndsWith('/removePassword')) { return }
            if ($Method -eq 'GET') {
                if ($Uri.StartsWith("/v1.0/servicePrincipals(appId=")) {
                    return @{id=$resourceId;appId='00000003-0000-0000-c000-000000000000'
                        oauth2PermissionScopes=@('openid','profile','User.Read' | ForEach-Object {
                            @{value=$_;isEnabled=$true;id=[guid]::NewGuid().ToString()}
                        })}
                }
                if ($Uri -like '/v1.0/groups/*/members*') { return [pscustomobject]@{value=$groupMembers} }
                if ($Uri -like '/v1.0/groups/*/appRoleAssignments') {
                    return [pscustomobject]@{value=@($objects.Values | Where-Object { $_['principalType'] -eq 'Group' -and $_.principalId -eq $Uri.Split('/')[3] })}
                }
                if ($Uri.StartsWith('/v1.0/oauth2PermissionGrants?')) {
                    $page = [pscustomobject]@{value=@($objects.Values | Where-Object { $_.ContainsKey('consentType') })}
                    if ($moreGrants) { $page | Add-Member NoteProperty '@odata.nextLink' 'next' }
                    return $page
                }
                if ($Uri.EndsWith('/appRoleAssignedTo')) {
                    return [pscustomobject]@{value=@($objects.Values | Where-Object { $_.ContainsKey('principalType') })}
                }
                if ($Uri.EndsWith('/federatedIdentityCredentials')) { return [pscustomobject]@{value=@()} }
                if (!$objects.ContainsKey($Uri)) { throw 'Unexpected read' }
                return $objects[$Uri]
            }
            $data = $Body | ConvertFrom-Json -AsHashtable
            if ($Uri.EndsWith('/addPassword')) {
                $key = [guid]::NewGuid().ToString()
                $objects[$Uri.Replace('/addPassword','')].passwordCredentials=@(@{keyId=$key})
                return @{keyId=$key;secretText='fake-private-test'}
            }
            if ($Uri -eq '/v1.0/applications') { $data.appId = [guid]::NewGuid().ToString() }
            if ($Uri.EndsWith('/appRoleAssignments')) { $data.principalType='User' }
            if ($Uri.EndsWith('/oauth2PermissionGrants') -and $badConsent) { $data.consentType='AllPrincipals' }
            if ($Uri -eq '/v1.0/groups') { $data.groupTypes=@() }
            if ($Uri -like '/v1.0/groups/*/appRoleAssignments') { $data.principalType='Group' }
            $data.id = [guid]::NewGuid().ToString()
            $objects["$Uri/$($data.id)"] = $data
            $data
        }
    }
    BeforeEach {
        $extraScopes = @('Group.ReadWrite.All')
        $groupMembers = @()
        $objects = @{}
        $log = [Collections.Generic.List[string]]::new()
        $directoryTenant = [guid]::NewGuid().ToString()
        $resourceId = [guid]::NewGuid().ToString()
        $retries = 0
        $moreGrants = $false
        $badConsent = $false
        $argsForSetup = @{EnvironmentName='school01';SubscriptionId=[guid]::NewGuid();TenantId=$directoryTenant
            OperatorObjectId=[guid]::NewGuid();ExpectedAccount='setup@example.invalid';Confirm=$false}
        $file = "$TestDrive/.config/azd-santa/school01.entra"
    }
    It 'limits consent to the assigned operator, writes privately and removes the matching app' {
        $created = & $command @argsForSetup -Action Register
        $created.Consent | Should -BeExactly Principal
        ($created | ConvertTo-Json) | Should -Not -Match 'fake-private'
        $app = $objects[$log[1].Substring(5) + '/' + (Get-Content "$file.json.complete" -Raw|ConvertFrom-Json).application]
        $app.signInAudience | Should -Be AzureADMyOrg
        $app.web.redirectUris | Should -Be @($created.CallbackUri)
        $app.requiredResourceAccess[0].resourceAccess.Count | Should -Be 2
        $log[3] | Should -BeExactly "POST /v1.0/users/$($argsForSetup.OperatorObjectId)/appRoleAssignments"
        $grant = $objects.Values | Where-Object { $_.ContainsKey('consentType') }
        $grant.scope | Should -BeExactly 'openid profile'
        $grant.principalId | Should -Be "$($argsForSetup.OperatorObjectId)"
        $grant.resourceId | Should -Be $resourceId
        [int][IO.File]::GetUnixFileMode($file) | Should -Be 384
        (Get-Content $file).Count | Should -Be 5
        { & $command @argsForSetup -Action Register } | Should -Throw '*exist*'
        & $command @argsForSetup -Action Remove
        Test-Path $file | Should -BeFalse
        $log[-5] | Should -Match '/removePassword$'
        $log[-4] | Should -Match '^DELETE /v1.0/oauth2PermissionGrants/'
        $log[-2] | Should -Match '^DELETE /v1.0/servicePrincipals/'
        $log[-1] | Should -Match '^DELETE /v1.0/applications/'
    }
    It 'creates an empty admin group by default and refuses removal with members' {
        $extraScopes=@()
        { & $command @argsForSetup -Action Register } | Should -Throw '*Group.ReadWrite.All*'
        $log.Count | Should -Be 0
        $extraScopes=@('Group.ReadWrite.All')
        $null=& $command @argsForSetup -Action Register
        $saved=Get-Content "$file.json.complete" -Raw | ConvertFrom-Json
        $group=$objects["/v1.0/groups/$($saved.adminGroup)"]
        $group.securityEnabled | Should -BeTrue
        $group.mailEnabled | Should -BeFalse
        (Get-Content $file) | Should -Contain "AZD_SANTA_ENTRA_ADMIN_GROUP_ID=$($saved.adminGroup)"
        $groupMembers=@(@{id=$resourceId})
        { & $command @argsForSetup -Action Remove } | Should -Throw '*Remove members*'
        @($log | Where-Object {$_ -like 'DELETE *'}).Count | Should -Be 0
        $groupMembers=@()
        & $command @argsForSetup -Action Remove
        $log | Should -Contain "DELETE /v1.0/groups/$($saved.adminGroup)"
    }
    It 'supports an optional reader group at setup or later (<now>)' -ForEach @(@{now=$true},@{now=$false}) {
        $null = & $command @argsForSetup -Action Register -ReadOnlyGroup:$now
        $saved = Get-Content "$file.json.complete" -Raw | ConvertFrom-Json
        $before = (Get-FileHash $file).Hash
        Test-Path "$file.json.readonly" | Should -Be $now
        & $command @argsForSetup -Action AddReadOnlyGroup
        & $command @argsForSetup -Action AddReadOnlyGroup
        $reader = Get-Content "$file.json.readonly" -Raw
        $objects["/v1.0/groups/$reader"].displayName | Should -BeExactly 'Santa Zentral school01 Read Only'
        $assignments = @($objects.Values | Where-Object { $_.principalId -eq $reader })
        $assignments.Count | Should -Be 1
        $assignments[0].appRoleId | Should -BeExactly $saved.readerRole
        $saved.readerRole | Should -Not -Be $saved.role
        @($log | Where-Object { $_ -eq 'POST /v1.0/groups' }).Count | Should -Be 2
        (Get-FileHash $file).Hash | Should -BeExactly $before
        & $command @argsForSetup -Action Remove
        $log | Should -Contain "DELETE /v1.0/groups/$reader"
        Test-Path "$file.json.readonly" | Should -BeFalse
    }
    Context 'after a group member consents' {
        AfterEach { Get-ChildItem "$TestDrive/.config/azd-santa/school01.entra*" | Remove-Item }
        BeforeEach {
            $null = & $command @argsForSetup -Action Register
            $saved = Get-Content "$file.json.complete" -Raw | ConvertFrom-Json
            $person = [guid]::NewGuid().ToString()
            $objects.default = @{principalId=$person;principalType='User';resourceId=$saved.principal;appRoleId=[guid]::Empty.ToString()}
            $objects.personal = @{id='personal';clientId=$saved.principal;principalId=$person;resourceId=$resourceId
                consentType='Principal';scope='profile openid'}
            $log.Clear()
        }
        It 'allows adding Read Only and retiring the app without changing personal assignments' {
            & $command @argsForSetup -Action AddReadOnlyGroup
            $log | Should -Contain "GET /v1.0/oauth2PermissionGrants?`$filter=clientId eq '$($saved.principal)'"
            & $command @argsForSetup -Action Remove
            $log | Should -Contain "DELETE /v1.0/servicePrincipals/$($saved.principal)"
            $log | Should -Not -Contain 'DELETE /v1.0/oauth2PermissionGrants/personal'
        }
        It 'blocks writes for <case>' -ForEach @('missing','wrong user','wrong client','scope','tenant','role','group','resource','duplicate','paged').ForEach({ @{case=$_} }) {
            switch ($case) {
                'missing' { $objects.Remove('personal') }
                'wrong user' { $objects.personal.principalId = [guid]::NewGuid().ToString() }
                'wrong client' { $objects.personal.clientId = [guid]::NewGuid().ToString() }
                'scope' { $objects.personal.scope += ' User.Read' }
                'tenant' { $objects.personal.consentType = 'AllPrincipals' }
                'role' { $objects.default.appRoleId = $saved.role }
                'group' { $objects.default.principalType = 'Group' }
                'resource' { $objects.default.resourceId = [guid]::NewGuid().ToString() }
                'duplicate' { $objects.extra = $objects.default.Clone() }
                'paged' { $moreGrants = $true }
            }
            { & $command @argsForSetup -Action AddReadOnlyGroup } | Should -Throw
            { & $command @argsForSetup -Action Remove } | Should -Throw
            @($log | Where-Object { $_ -notlike 'GET *' }).Count | Should -Be 0
            Test-Path $file | Should -BeTrue
        }
    }
    It 'binds only the installed managed identity without creating an app password' {
        $null = & $command @argsForSetup -Action Register -ManagedSignIn
        $settings = Get-Content $file -Raw
        $settings | Should -Not -Match 'CLIENT_SECRET'
        $settings | Should -Match 'MANAGED_IDENTITY_ID=/subscriptions/'
        $app = $objects.Values | Where-Object { $_.ContainsKey('web') }
        $app.passwordCredentials = @()
        $app.keyCredentials = @()
        $instance = [guid]::NewGuid()
        $subjectId = [guid]::NewGuid().ToString()
        $selector = (($settings -split "`n" -like '*MANAGED_IDENTITY_ID=*')[0].Split('=')[-1])
        function az {
            $global:LASTEXITCODE = 0
            $tags = @{'azd-env-name'='school01';'azd-solution'='azd-santa'}
            if ($args[0] -eq 'vm') {
                @{id=$args[3];vmId="$instance";tags=$tags;identity=@{userAssignedIdentities=@{
                    $selector=@{principalId=$subjectId}
                }}} | ConvertTo-Json -Depth 8
            } elseif ($args[0] -eq 'identity') {
                @{id=$selector;tags=$tags;tenantId=$directoryTenant;principalId=$subjectId} | ConvertTo-Json
            } else { throw 'Unexpected operation' }
        }
        { & $command @argsForSetup -Action Federate -VmInstanceId ([guid]::NewGuid()) } | Should -Throw '*VM identity*'
        & $command @argsForSetup -Action Federate -VmInstanceId $instance
        $trusts = @($objects.Values | Where-Object { $_.ContainsKey('subject') })
        $trusts.Count | Should -Be 1
        $trusts[0].subject | Should -BeExactly $subjectId
        $trusts[0].issuer | Should -BeExactly "https://login.microsoftonline.com/$directoryTenant/v2.0"
        & $command @argsForSetup -Action Remove
        ($log -join ' ') | Should -Not -Match 'Password'
    }
    It 'makes no requests under WhatIf or for mismatched or retrying sessions' {
        & $command @argsForSetup -Action Register -WhatIf
        & $command @argsForSetup -Action Remove -WhatIf
        $retries=3
        { & $command @argsForSetup -Action Register } | Should -Throw '*Graph tenant*'
        $retries=0
        $directoryTenant=[guid]::NewGuid().ToString()
        { & $command @argsForSetup -Action Register } | Should -Throw '*Graph tenant*'
        $log.Count | Should -Be 0
    }
    It 'does not create a credential or retry after a mismatched grant response' {
        $argsForSetup.EnvironmentName='failed'
        $file = "$TestDrive/.config/azd-santa/failed.entra"
        $badConsent=$true
        { & $command @argsForSetup -Action Register } | Should -Throw '*operator consent*'
        { & $command @argsForSetup -Action Register } | Should -Throw '*exist*'
        $log[-1] | Should -Be 'POST /v1.0/oauth2PermissionGrants'
        Test-Path $file | Should -BeFalse
    }
    It 'rejects changed registration before revoking or deleting anything' {
        $null = & $command @argsForSetup -Action Register
        $app = $objects.Values | Where-Object { $_.ContainsKey('web') }
        $app.web.redirectUris=@('https://other.example/')
        $log.Clear()
        { & $command @argsForSetup -Action Remove } | Should -Throw '*drifted*'
        @($log | Where-Object { $_ -notlike 'GET *' }).Count | Should -Be 0
        Test-Path $file | Should -BeTrue
    }
}
