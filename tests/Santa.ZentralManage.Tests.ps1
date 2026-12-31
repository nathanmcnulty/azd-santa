#Requires -Version 7.6
Describe 'Daily Zentral administration by name' -Skip:$IsWindows {
    BeforeAll {
        $root = Split-Path $PSScriptRoot -Parent
        $vm = New-Item "$TestDrive/experiments/vm" -ItemType Directory -Force
        $guide = New-Item "$TestDrive/zentral" -ItemType Directory
        $null = New-Item "$TestDrive/experiments/server" -ItemType Directory
        Copy-Item "$root/experiments/server/zentral-source.lock.json" "$TestDrive/experiments/server"
        foreach ($name in 'PilotEnrollmentTransport.psm1','SetupTransport.psm1','SealedSetup.psm1','HttpsEndpoint.psm1','PilotEnrollmentProfile.cs') {
            Copy-Item "$root/experiments/server/$name" "$TestDrive/experiments/server"
        }
        $manage = "$guide/Manage.ps1"
        Copy-Item "$root/zentral/Manage.ps1" $manage
        Copy-Item "$root/experiments/vm/ZentralContext.ps1" $vm
        @'
$sub = '11111111-1111-4111-8111-111111111111'
$tenant = '22222222-2222-4222-8222-222222222222'
function Invoke-PrivateAzd($Arguments,[switch]$Json,[switch]$SingleDocument) {
    $script:lab = $Arguments[3]
    @{AZURE_ENV_NAME=$script:lab; SANTA_PRIVATE_BACKEND_INSTALL='true'; SANTA_PRIVATE_HTTPS_ORIGIN='true'
      SANTA_PRIVATE_ENTRA='true'; SANTA_KEEP_RUNNING=($script:lab -eq 'continuous').ToString().ToLowerInvariant()
      SANTA_POLICY_BACKUP=($script:lab -ne 'off').ToString().ToLowerInvariant(); SANTA_POLICY_FILE='/private/recovery.json'
      SANTA_PORTAL_SOURCE='1.1.1.1/32'; SANTA_OPERATOR_BINDING_PATH="$PSScriptRoot/operator-binding-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json"}
}
function Get-PrivateEnvironmentDirectory { $PSScriptRoot }
function Assert-SantaPrivateDestination {}
function Assert-SantaSetupBinding {}
function Assert-PrivateProvisionedVmOutputs {}
function Read-PrivateVmStatusFile($path) {
    if ($path.EndsWith('.complete')) {
        if ($script:lab -eq 'anonymous') { throw 'Unexpected account lookup' }
        $hostName = if ($script:lab -eq 'mismatch') { 'foreign' } else { $script:lab }
        return @{subscription=$sub; tenant=$tenant; callback="https://$hostName/accounts/entra/callback/"
            operator='33333333-3333-4333-8333-333333333333'}
    }
    @{EnvironmentName=$script:lab; Origin="https://$script:lab"; SubscriptionId=$sub; TenantId=$tenant
      VmInstanceId='44444444-4444-4444-8444-444444444444'; ResourceGroup="rg-$script:lab"}
}
function ConvertFrom-PrivateVmStatusJson($text) { $text }
function Invoke-PrivateAzure($Arguments,[switch]$SingleDocument) {
    if ($Arguments -join ' ' -eq "group exists --subscription $sub --name rg-$script:lab") { return $script:lab -ne 'retired' }
    if ($Arguments -join ' ' -ne "account show --subscription $sub") { throw 'Unexpected Azure command' }
    @{id=$sub;tenantId=$tenant;state='Enabled';environmentName='AzureCloud';user=@{name='admin@example.org';type='user'}}
}
Export-ModuleMember -Function @()
'@ | Set-Content "$vm/PrivateVmInstall.psm1"
        @'
[CmdletBinding(SupportsShouldProcess)]
param($Action,$EnvironmentName,$PrivateDirectory,$OperatorObjectId,$Account,$ExpectedVmInstanceId,
      $SourceCidr,[switch]$Portal,[switch]$KeepRunning,$Serial,$HardwareUuid,$ReplacementName,$SubscriptionId,$RecoveryFile,$OriginalOperatorId)
if ($PSCmdlet.ShouldProcess('test target','run')) { $PSBoundParameters }
'@ | Set-Content "$vm/Invoke-SantaZentralServer.ps1","$guide/Start.ps1","$guide/Status.ps1"
    }
    AfterAll {
        Get-Module PilotEnrollmentTransport | Where-Object { $_.Path -eq "$TestDrive/experiments/server/PilotEnrollmentTransport.psm1" } | Remove-Module
    }
    It 'keeps default status and power commands independent of enrollment' {
        (& $manage anonymous).EnvironmentName | Should -Be anonymous
        (& $manage anonymous Stop).Action | Should -Be Stop
        (& $manage anonymous Resume).KeepRunning | Should -BeFalse
        (& $manage continuous Resume).KeepRunning | Should -BeTrue
        & $manage continuous Resume -WhatIf | Should -BeNullOrEmpty
    }
    It 'checks the selected network and maintains exactly the selected mode' {
        (& $manage anonymous Check -Mode Dashboard).SourceCidr | Should -Be '1.1.1.1/32'
        $dashboard = & $manage anonymous Maintain -Mode Dashboard
        $dashboard.Action | Should -Be MaintainPortal
        $dashboard.ExpectedVmInstanceId | Should -Be '44444444-4444-4444-8444-444444444444'
        $null = New-Item "$TestDrive/export.mobileconfig.intent.json" -ItemType File
        $combined = & $manage school Maintain -PrivateDirectory $TestDrive
        $combined.Action | Should -Be MaintainSync
        $combined.Portal | Should -BeTrue
        (& $manage school Maintain -Mode Device).Portal | Should -BeFalse
    }
    It 'uses the original operator and directory without passing recovery material to Backup' {
        & $manage school Backup -WhatIf | Should -BeNullOrEmpty
        $backup = & $manage school Backup
        $backup.PrivateDirectory | Should -Be (Join-Path $HOME school)
        $backup.Account | Should -Be admin@example.org
        $backup.OperatorObjectId | Should -Be '33333333-3333-4333-8333-333333333333'
        $backup.ContainsKey('RecoveryFile') | Should -BeFalse
        { & $manage off Backup } | Should -Throw '*No saved recovery*'
        { & $manage mismatch Backup } | Should -Throw '*registration*'
    }
    It 'requires retirement and starts only a replacement with the saved file' {
        Mock Read-Host { 'second' }
        { & $manage school Recover } | Should -Throw '*retirement*'
        $private = Join-Path $TestDrive 'original'
        $null = [IO.Directory]::CreateDirectory($private,[IO.UnixFileMode]448)
        $intent = Join-Path $private 'export.mobileconfig.intent.json'
        $transport = Import-Module "$TestDrive/experiments/server/PilotEnrollmentTransport.psm1" -PassThru
        & $transport {
            param($path,$source)
            $binding = @{EnvironmentName='retired';Origin='https://retired';SubscriptionId='11111111-1111-4111-8111-111111111111'
                TenantId='22222222-2222-4222-8222-222222222222';VmInstanceId='44444444-4444-4444-8444-444444444444'
                ResourceGroup='rg-retired';SourceCommit=$source}
            $request = @{scope='azd-santa-pilot-enrollment-v1';nonce='synthetic';serial='test';hardware_uuid='test';recipient_public_key='test'
                deployment_sha256=(Pilot-Hash (Pilot-Json $binding));origin=$binding.Origin;source_commit=$source
                operator_username="entra-$($binding.TenantId)-33333333-3333-4333-8333-333333333333"}
            @{scope='one-pilot-enrollment-attempt-v1';binding=$binding;request=$request;context_sha256=(Pilot-Hash (Pilot-Json $request))} |
                ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $path
            [IO.File]::SetUnixFileMode($path,[IO.UnixFileMode]384)
        } $intent (Get-Content "$TestDrive/experiments/server/zentral-source.lock.json" -Raw | ConvertFrom-Json).commit
        $replacement = & $manage retired Recover -PrivateDirectory $private
        $replacement.ReplacementName | Should -Be second
        $replacement.SubscriptionId | Should -Be '11111111-1111-4111-8111-111111111111'
        $replacement.OriginalOperatorId | Should -Be '33333333-3333-4333-8333-333333333333'
        $replacement.RecoveryFile | Should -Be '/private/recovery.json'
        & $manage retired Recover -PrivateDirectory $private -WhatIf | Should -BeNullOrEmpty
        $changed = (Get-Content $intent -Raw).Replace('33333333-','55555555-')
        Set-Content $intent $changed
        { & $manage retired Recover -PrivateDirectory $private } | Should -Throw '*Intent mismatch*'
        [IO.File]::SetUnixFileMode($private,[IO.UnixFileMode]493)
        { & $manage retired Recover -PrivateDirectory $private } | Should -Throw '*0700*'
    }
    It 'creates a private enrollment directory only outside preview' {
        Mock Read-Host { 'test' }
        $private = "$TestDrive/private"
        & $manage school Enroll -PrivateDirectory $private -WhatIf | Should -BeNullOrEmpty
        Test-Path $private | Should -BeFalse
        $enrolled = & $manage school Enroll -PrivateDirectory $private
        $enrolled.Action | Should -Be Enroll
        [int](Get-Item $private).UnixFileMode | Should -Be 448
    }
}
