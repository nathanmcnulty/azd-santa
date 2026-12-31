#Requires -Version 7.6
Describe 'Temporary Zentral server orchestration' {
    BeforeAll {
        $vm = New-Item -ItemType Directory -Path "$TestDrive/vm"
        $server = New-Item -ItemType Directory -Path "$TestDrive/server"
        $command = "$vm/Invoke-SantaZentralServer.ps1"
        Copy-Item "$PSScriptRoot/../experiments/vm/Invoke-SantaZentralServer.ps1" $command
        Copy-Item "$PSScriptRoot/../experiments/vm/ZentralContext.ps1" $vm
        $sub = '12345678-1234-5678-abcd-012345678901'
        $install = @{EnvironmentName='lab01'; SubscriptionId=$sub; Action='Install'; Confirm=$false}
        # Isolate every executable dependency, including private module functions.
        @'
function python3 { $script:LASTEXITCODE=0 }
function Invoke-PrivateEntraSeal($name) {
    "preflight $name"
    if ($name -eq 'bad') { throw 'preflight failed' }
}
function Invoke-PrivateAzure($Arguments,[switch]$SingleDocument) {
    if ($Arguments[0] -eq 'account') { return @{tenantId='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';id=$Arguments[-1];state='Enabled'} }
    if ($Arguments[1] -eq 'deallocate') { return }
    if ($Arguments[1] -eq 'auto-shutdown') {
        if ($script:lab -eq 'failed') { throw 'Shutdown failed' }
        if ($Arguments[-1] -notmatch '^\d{4}$') { throw 'Bad shutdown time' }
        $script:scheduled=$true
        return
    }
    if ($Arguments[1] -eq 'start') {
        if (!$script:scheduled -or $Arguments[-1] -ne 'vm') { throw 'Wrong start' }
        $script:running=$true
        return
    }
    if ($Arguments -join ' ' -notlike 'group exists --subscription 12345678-1234-5678-abcd-012345678901 --name rg-azd-santa-vm-*') { throw 'wrong group lookup' }
    $Arguments[-1] -eq 'rg-azd-santa-vm-used'
}
function Invoke-PrivateAzd($Arguments,[switch]$Json,[switch]$SingleDocument) {
    if (!$Json) {
        if ($Arguments[0] -eq 'up' -and $Arguments -contains 'fail') { throw 'hidden details' }
        return $Arguments -join ' '
    }
    $script:lab = $Arguments[3]
    $script:attempted = $false
    $script:scheduled = $false
    $script:running = $script:lab -eq 'active'
    $entra = if ($script:lab -eq 'localonly') { 'false' } else { 'true' }
    $envName = if ($script:lab -eq 'wrong') { 'other' } else { $script:lab }
    $backup = if ($script:lab -eq 'backups') { 'true' } else { 'false' }
    @{SANTA_POLICY_BACKUP=$backup; SANTA_POLICY_FILE='/private/recovery.json'; SANTA_POLICY_SELECTION='new'
      AZURE_ENV_NAME=$envName; SANTA_PRIVATE_BACKEND_INSTALL='true'; SANTA_PRIVATE_HTTPS_ORIGIN='true'
      SANTA_PRIVATE_ENTRA=$entra; SANTA_OPERATOR_BINDING_PATH="$PSScriptRoot/operator-binding-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json"}
}
function Get-PrivateEnvironmentDirectory { $PSScriptRoot }
$server = $PSScriptRoot
$script:edgePython = 'Read-TestRequest'
function Read-TestRequest { $input | Out-String; $script:LASTEXITCODE=0 }
function Get-PrivateHeldHttpsSelection($name,[switch]$Restricted,$ApprovedBinding,$DeviceSource) {
    Assert-TestApproval $ApprovedBinding
    if (!$Restricted) { throw 'Expected restricted mode' }
    @{Facts=@{DeviceSource=$DeviceSource}}
}
function Read-PrivateVmStatusFile { '{}' }
function Get-SantaPrivateVmDeploymentTarget {
    param([switch]$StrictIdentity, [scriptblock]$ReadAzure)
    if ($StrictIdentity -and (!$ReadAzure -or $ReadAzure.ToString() -notmatch "-SingleDocument")) { throw "Expected the strict JSON reader" }
    if ($script:lab -eq 'swap' -and $script:scheduled) { return @{VmInstanceId='other'} }
    @{VmId='vm';VmInstanceId='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'}
}
function Assert-PrivateStatusBinding($Binding,$Target) {
    if ($Binding.VmInstanceId -ne $Target.VmInstanceId) { throw 'VM mismatch' }
}
function Get-PrivateVmStatus {
    @{Check='verified';SavedEvidence='matching-local-receipt-and-binding'
      PowerState=if ($script:running) { 'running' } else { 'deallocated' }}
}
function ConvertFrom-PrivateVmStatusJson {
    $origin = if ($script:lab -eq 'school') { 'https://santa-1234567812345678-school-vm.westus2.cloudapp.azure.com' } else { 'https://lab.example' }
    @{SubscriptionId='12345678-1234-5678-abcd-012345678901';VmId='vm';EnvironmentName=$script:lab; VmInstanceId='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'; TenantId='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'; Origin=$origin} }
function Assert-SantaPrivateDestination {}
function Assert-SantaSetupBinding {}
function Assert-PrivateProvisionedVmOutputs {}
function Assert-TestApproval($binding) {
    if ($binding.Origin -cnotin 'https://lab.example','https://santa-1234567812345678-school-vm.westus2.cloudapp.azure.com' -or $binding.VmInstanceId -cne 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb') { throw 'Missing approval' }
}
function Get-PrivateVmHeldHttpsReadiness($EnvironmentName,$ApprovedBinding,[switch]$CertificateStatus,[switch]$AllowUnissued) {
    Assert-TestApproval $ApprovedBinding
    if ($CertificateStatus -and $AllowUnissued) { return @{CanIssue=($EnvironmentName -ne 'full')} }
    if ($CertificateStatus) {
        $changed = $script:attempted -and $EnvironmentName -ne 'unchanged'
        return [pscustomobject]@{
            RenewalDue=(!$changed -and $EnvironmentName -ne 'early')
            Fingerprint=if ($changed) { 'b'*64 } else { 'a'*64 }
            ExpiresUtc=if ($changed) { ([datetime]'2030-04-01Z').ToUniversalTime() } else { ([datetime]'2030-01-01Z').ToUniversalTime() }
        }
    }
    @{acme_empty=($EnvironmentName -ne 'full')}
}
function Invoke-PrivateVmHeldCertificateTrial($EnvironmentName,$Mode,$ApprovedBinding) {
    Assert-TestApproval $ApprovedBinding
    if ($Mode -eq 'Renew') {
        if ($EnvironmentName -eq 'early' -or $script:attempted) { throw 'Unexpected renewal attempt' }
        $script:attempted = $true
        $changed = $EnvironmentName -ne 'unchanged'
        return @{AttemptDirectory='attempt';Certificate=@{
            previous_certificate=@{certificate_sha256='a'*64}
            http_status=503; renewal_observed=$changed
            certificate_sha256=if ($changed -and $EnvironmentName -ne 'drift') { 'b'*64 } else { 'a'*64 }
            certificate_expires_utc=if ($changed) { [datetime]'2030-04-01Z' } else { [datetime]'2030-01-01Z' }
        }}
    }
    "$EnvironmentName $Mode"
}
function Invoke-PrivateVmRestrictedHttpsWindow($EnvironmentName,$SourceCidr,$ApprovedBinding) {
    Assert-TestApproval $ApprovedBinding
    "$EnvironmentName $SourceCidr"
}
Export-ModuleMember -Function @()
'@ | Set-Content "$vm/PrivateVmInstall.psm1"
        @'
param($Action,$Serial,$HardwareUuid,$OperatorUsername,$OperatorEmail,$PrivateOutputPath,$Account,$DeploymentBindingPath,[switch]$ReadbackOnUnknown)
if ($Action -eq 'Plan') { return @{scope='santa-pilot-enrollment-plan-v1'} }
$PSBoundParameters
'@ | Set-Content "$server/Invoke-SantaPilotEnrollment.ps1"
    }

    It 'signs in only after confirmation and releases the setup session after registration and removal' -Skip:$IsWindows {
        @'
param($Action,$ExpectedAccount,[switch]$Confirm)
if ($ExpectedAccount -ne 'setup@example.invalid' -or !(Test-Path "$PSScriptRoot/connected")) { throw 'Wrong setup account' }
New-Item -ItemType File "$PSScriptRoot/$Action" -ErrorAction Stop | Out-Null
'@ | Set-Content "$vm/Invoke-SantaZentralIdentity.ps1"
        $trace = @{path="$vm/connected";active=$false;events=[Collections.Generic.List[string]]::new();fail=$false}
        function Get-MgContext { if ($trace.active) { @{Account='setup@example.invalid'} } }
        function Connect-MgGraph($TenantId,$LoginHint,$Scopes,$ContextScope,[switch]$NoWelcome) {
            $TenantId | Should -Be $setup.TenantId
            $LoginHint | Should -BeExactly $setup.ExpectedAccount
            $ContextScope | Should -BeExactly Process
            $Scopes | Should -Be @('Application.ReadWrite.All','AppRoleAssignment.ReadWrite.All','DelegatedPermissionGrant.ReadWrite.All','Group.ReadWrite.All')
            $trace.active=$true
            $trace.events.Add('login')
        }
        function Set-MgRequestContext($MaxRetry,$ClientTimeout) {
            $MaxRetry | Should -Be 0
            $ClientTimeout | Should -Be 30
            $trace.events.Add('settings')
            if ($trace.fail) { throw 'Cannot set policy' }
            $null=New-Item -ItemType File $trace.path
        }
        function Disconnect-MgGraph { Remove-Item $trace.path -ErrorAction SilentlyContinue; $trace.active=$false; $trace.events.Add('logout') }
        $setup = @{TenantId='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';ExpectedAccount='setup@example.invalid'
            OperatorObjectId=$sub;SubscriptionId=$sub;EnvironmentName='school';Confirm=$false;SetupSignIn=$true}
        $null = & $command @setup -Action Up -RegisterOperator -WhatIf
        $null = & $command @setup -Action RemoveOperator -WhatIf
        $null = & $command @setup -Action AddReadOnlyGroup -WhatIf
        { & $command @setup -Action Plan } | Should -Throw '*SetupSignIn requires*'
        $trace.active=$true
        { & $command @setup -Action RemoveOperator } | Should -Throw '*fresh PowerShell*'
        $trace.active | Should -BeTrue
        $trace.events.Count | Should -Be 0
        $trace.active=$false
        $null = & $command @setup -Action Up -RegisterOperator
        $null = & $command @setup -Action RemoveOperator
        Test-Path "$vm/Register" | Should -BeTrue
        Test-Path "$vm/Remove" | Should -BeTrue
        $trace.events.ToArray() | Should -Be @('login','settings','logout','login','settings','logout')
        $trace.events.Clear()
        $trace.fail=$true
        { & $command @setup -Action Up -RegisterOperator } | Should -Throw '*Cannot set policy*'
        $trace.events.ToArray() | Should -Be @('login','settings','logout')
        $trace.active | Should -BeFalse
    }

    It 'combines registration, installation and issuance for the approved subscription only' -Skip:$IsWindows {
        @'
param($Action,$OperatorObjectId,$TenantId,$ExpectedAccount,$EnvironmentName,$SubscriptionId,[switch]$Confirm)
if ($Action -ne 'Register' -or $ExpectedAccount -ne 'setup@example.invalid') { throw 'Unexpected registration' }
New-Item -ItemType File "$PSScriptRoot/registered" -ErrorAction Stop
'@ | Set-Content "$vm/Invoke-SantaZentralIdentity.ps1"
        $up = @{Action='Up';RegisterOperator=$true;TenantId='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';ExpectedAccount='setup@example.invalid'
            OperatorObjectId=$sub;SubscriptionId=$sub;EnvironmentName='school';Confirm=$false}
        $null = & $command @up -WhatIf
        { & $command @up -TenantId $sub } | Should -Throw '*tenant mismatch*'
        Test-Path "$vm/registered" | Should -BeFalse
        $output = & $command @up
        Test-Path "$vm/registered" | Should -BeTrue
        $output[-2] | Should -BeExactly 'up --environment school --no-prompt'
        $output[-1] | Should -BeExactly 'school Issue'
        @'
import sys, json
action, file, user, selection, env, subscription, tenant = sys.argv[1:]
assert selection == 'latest' and user == 'setup@example.invalid'
assert file.endswith('/recovery.json')
if action == 'preflight':
    from pathlib import Path
    sys.exit(1 if Path(file).exists() else 0)
elif action == 'provision':
    assert json.load(sys.stdin)['binding']['EnvironmentName'] == env
    print('private-store-selected')
else:
    assert action == 'plan'
'@ | Set-Content "$server/policy_control.py"
        Remove-Item "$vm/registered"
        $key = "$TestDrive/recovery.json"
        { & $command @up -RestoreFrom $key -BackupKeyFile $key } | Should -Throw '*one absolute*'
        { & $command @up -RestoreFrom 'relative' } | Should -Throw '*one absolute*'
        $null = New-Item $key -ItemType File
        $null = & $command @up -RestoreFrom $key -WhatIf
        { & $command @up -RestoreFrom $key } | Should -Throw '*No app or VM created*'
        Test-Path "$vm/registered" | Should -BeFalse
        Remove-Item $key
        $output = & $command @up -RestoreFrom $key -KeepRunning -SourceCidr '1.1.1.1/32'
        $output | Should -Contain 'env set SANTA_PORTAL_SOURCE 1.1.1.1/32 --environment school --no-prompt'
        $output | Should -Contain 'env set SANTA_KEEP_RUNNING true --environment school --no-prompt'
        $output | Should -Contain 'env set SANTA_POLICY_BACKUP true --environment school --no-prompt'
        $output | Should -Contain 'env set SANTA_POLICY_SELECTION latest --environment school --no-prompt'
        $output | Should -Contain 'private-store-selected'
        $output[-1] | Should -BeExactly 'school Issue'
    }
    It 'resumes only the deallocated installation after scheduling shutdown and rechecking its identity' {
        { & $command lab01 -Action Resume -KeepRunning -Confirm:$false } | Should -Throw '*continuous deployment*'
        { & $command lab01 -Action Resume -ExpectedVmInstanceId $sub -Confirm:$false } | Should -Throw '*instance ID*'
        (& $command lab01 -Action Resume -Confirm:$false).PowerState | Should -Be running
        & $command failed -Action Resume -WhatIf | Should -BeNullOrEmpty
        { & $command active -Action Resume -Confirm:$false } | Should -Throw '*deallocated*'
        { & $command failed -Action Resume -Confirm:$false } | Should -Throw '*Shutdown failed*'
        { & $command swap -Action Resume -Confirm:$false } | Should -Throw '*VM mismatch*'
        $null=New-Item "$vm/https-window.pending" -ItemType File
        try { { & $command lab01 -Action Resume -Confirm:$false } | Should -Throw '*Reconcile*' }
        finally { Remove-Item "$vm/https-window.pending" }
    }
    It 'deallocates and retires using the saved instance' {
        'param($TenantId,$SubscriptionId,$EnvironmentName,$VmInstanceId) "$EnvironmentName $VmInstanceId"' | Set-Content "$vm/Remove-SantaVmLab.ps1"
        (& $command lab01 -Action Stop -Confirm:$false).PowerState | Should -Be deallocated
        (& $command lab01 -Action Retire -Confirm:$false) | Should -Be 'lab01 bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
        { & $command localonly -Action Retire } | Should -Throw '*Entra HTTPS lab*'
    }
    It 'only renews a due certificate for the expected VM and verifies the saved result' {
        $opts = @{Action='Maintain';ExpectedVmInstanceId='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';Confirm=$false}
        { & $command due @opts -ExpectedVmInstanceId $sub } | Should -Throw '*instance ID*'
        & $command due @opts -WhatIf | Should -BeNullOrEmpty
        (& $command due -Action CertificateStatus -Confirm:$false).RenewalDue | Should -BeTrue
        (& $command early @opts).RenewalDue | Should -BeFalse
        (& $command due @opts).RenewalObserved | Should -BeTrue
        (& $command unchanged @opts).RenewalObserved | Should -BeFalse
        { & $command drift @opts } | Should -Throw '*readback mismatch*'
    }
    It 'plans offline by default' {
        $result = & $command lab01 -SubscriptionId $sub
        $result.Origin | Should -BeExactly 'https://santa-1234567812345678-lab01-vm.westus2.cloudapp.azure.com'
        $result.CallbackUri | Should -BeExactly "$($result.Origin)/accounts/entra/callback/"
        { & $command lab01 } | Should -Throw '*SubscriptionId*'
    }
    It 'preflights before creating and pins all writes to the new environment' {
        $calls = & $command @install
        $calls[1..6] | Should -Be @('preflight lab01',"env new lab01 --subscription $sub --location westus2 --no-prompt",
            'env set SANTA_PRIVATE_BACKEND_INSTALL true --environment lab01 --no-prompt',
            'env set SANTA_PRIVATE_HTTPS_ORIGIN true --environment lab01 --no-prompt',
            'env set SANTA_PRIVATE_ENTRA true --environment lab01 --no-prompt','up --environment lab01 --no-prompt')
    }
    It 'stops on preflight, existing group or provisioning failure and skips group lookup under WhatIf' {
        $null = New-Item -ItemType Directory -Path "$vm/.azure/local" -Force
        { & $command @install -EnvironmentName local } | Should -Throw '*fresh nested*'
        { & $command @install -EnvironmentName bad } | Should -Throw '*preflight failed*'
        { & $command @install -EnvironmentName used } | Should -Throw '*rg-azd-santa-vm-used*'
        @(& $command @install -EnvironmentName used -WhatIf).Count | Should -Be 2
        { & $command @install -EnvironmentName fail } | Should -Throw '*Do not retry Install*'
    }
    It 'rejects non-Entra and wrong environments before confirmation for <_>' -ForEach @('Certificate','Open') {
        { & $command localonly -Action $_ -SourceCidr 192.0.2.1/32 -WhatIf } | Should -Throw '*Entra HTTPS lab*'
        { & $command wrong -Action $_ -SourceCidr 192.0.2.1/32 -WhatIf } | Should -Throw '*Wrong environment*'
    }
    It 'stops before endpoint selection under WhatIf' {
        & $command drift -Action Open -SourceCidr 192.0.2.1/32 -WhatIf | Should -BeNullOrEmpty
        & $command drift -Action Certificate -WhatIf | Should -BeNullOrEmpty
    }
    It 'issues only when the guest confirms missing certificates and passes through the restricted source' {
        $null = New-Item "$vm/https-window.pending" -ItemType File
        try { { & $command full -Action Certificate -Confirm:$false } | Should -Throw '*Reconcile*' }
        finally { Remove-Item "$vm/https-window.pending" }
        (& $command empty -Action Certificate -Confirm:$false) | Should -Be 'empty Issue'
        (& $command full -Action Certificate -Confirm:$false).CanIssue | Should -BeFalse
        (& $command lab01 -Action Open -SourceCidr 192.0.2.1/32 -Confirm:$false) | Should -Be 'lab01 192.0.2.1/32'
    }
    It 'checks the selected backup before shutdown without enrolling or stopping the Mac' -Skip:$IsWindows {
        Mock Test-Path { $false } -ParameterFilter { $LiteralPath -like '*/.git' }
        $dir = New-Item -ItemType Directory "$TestDrive/backup"
        [IO.File]::SetUnixFileMode($dir.FullName,448)
        $operator = @{EnvironmentName='backups'; Account='cli@example.org'; OperatorObjectId=$sub; PrivateDirectory=$dir.FullName; Confirm=$false}
        $intent = @{binding=@{VmInstanceId='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'}
            request=@{operator_username="entra-aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa-$sub";origin='https://lab.example'}}
        $intent | ConvertTo-Json | Set-Content "$dir/export.mobileconfig.intent.json"
        { & $command @operator -Action Backup -EnvironmentName lab01 } | Should -Throw '*no policy backup*'
        & $command @operator -Action Backup -WhatIf | Should -BeNullOrEmpty
        @'
import sys,json
assert sys.argv[1:6] == ['backup','/private/recovery.json','cli@example.org','new','backups']
assert json.load(sys.stdin)['request']['origin'] == 'https://lab.example'
print(json.dumps({'action':'unchanged','bytes':123}))
'@ | Set-Content "$server/policy_control.py"
        (& $command @operator -Action Backup).action | Should -Be 'unchanged'
        { & $command @operator -Action Backup -OperatorObjectId ([guid]::NewGuid()) } | Should -Throw '*Enrollment differs*'
    }
    It 'starts and stops only the approved Entra portal without needing a device' -Skip:$IsWindows {
        $network = @{SourceCidr='1.1.1.1/32'; Confirm=$false}
        { & $command localonly -Action StartPortal @network } | Should -Throw '*Entra HTTPS*'
        { & $command school -Action StartPortal -SourceCidr '1.1.1.1/24' } | Should -Throw '*SourceCidr*'
        { & $command school -Action Open -Portal @network } | Should -Throw '*sync command*'
        & $command school -Action StartPortal @network -WhatIf | Should -BeNullOrEmpty
        $start = & $command school -Action StartPortal @network
        $start.device.portal | Should -BeTrue
        $start.device.uuid | Should -BeNullOrEmpty
        $start.device.action | Should -BeExactly 'start'
        $start.source | Should -BeExactly $network.SourceCidr
        $check = & $command school -Action CheckPortal @network
        $check.device.action | Should -BeExactly 'check'
        $check.device.portal | Should -BeTrue
        $check.device.uuid | Should -BeNullOrEmpty
        $check.facts.DeviceSource | Should -BeExactly $network.SourceCidr
        { & $command school -Action MaintainPortal @network } | Should -Throw '*instance ID*'
        $maintain = & $command school -Action MaintainPortal @network -ExpectedVmInstanceId 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
        $maintain.device.action | Should -BeExactly 'maintain'
        $maintain.device.portal | Should -BeTrue
        $maintain.device.uuid | Should -BeNullOrEmpty
        $stop = & $command school -Action StopPortal @network
        $stop.device.action | Should -BeExactly 'stop'
        $stop.facts.DeviceSource | Should -BeExactly $network.SourceCidr
    }
    It 'binds portal and device routes to the same selected Mac for <Action>' -Skip:$IsWindows -ForEach @(
        @{Action='StartSync'},@{Action='CheckSync'},@{Action='MaintainSync'},@{Action='StopSync'}
    ) {
        Mock Test-Path { $false } -ParameterFilter { $LiteralPath -like "*/.git" }
        $folder = New-Item -ItemType Directory "$TestDrive/$Action"
        [IO.File]::SetUnixFileMode($folder.FullName,448)
        $instance = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
        $opts = @{EnvironmentName='lab01'; Account='cli@example.org'; OperatorObjectId=$sub; Confirm=$false
            PrivateDirectory=$folder.FullName; Action=$Action; ExpectedVmInstanceId=$instance; SourceCidr='1.1.1.1/32'}
        $uuid = [guid]::NewGuid().ToString().ToUpperInvariant()
        @{scope='one-pilot-enrollment-attempt-v1';binding=@{VmInstanceId=$instance}
          request=@{origin='https://lab.example';hardware_uuid=$uuid;operator_username="entra-aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa-$sub"}} |
            ConvertTo-Json | Set-Content "$folder/export.mobileconfig.intent.json"
        (& $command @opts).device.portal | Should -BeFalse
        $combined = & $command @opts -Portal
        $combined.device.portal | Should -BeTrue
        $combined.device.uuid | Should -BeExactly $uuid
        $combined.device.action | Should -BeExactly $Action.Replace('Sync','').ToLowerInvariant()
    }
    It 'plans under WhatIf, creates once with bound identity and uses saved intent for status' -Skip:$IsWindows {
        # Some runners place TestDrive under a Git checkout. Simulate an external directory.
        Mock Test-Path { $false } -ParameterFilter { $LiteralPath -like "*/.git" }
        $private = New-Item -ItemType Directory "$TestDrive/private"
        [IO.File]::SetUnixFileMode($private.FullName,448)
        $operator = @{EnvironmentName='lab01'; Account='cli@example.org'; OperatorObjectId=$sub; PrivateDirectory=$private.FullName; Confirm=$false}
        $device = @{Action='Enroll'; Serial='ABC123'; HardwareUuid=[guid]::NewGuid()}
        (& $command @operator @device -WhatIf).scope | Should -Be 'santa-pilot-enrollment-plan-v1'
        { & $command @operator @device -EnvironmentName wrong } | Should -Throw '*Wrong environment*'
        $created = & $command @operator @device
        $created.Action | Should -Be Create
        $created.OperatorEmail | Should -Be "entra-aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa-$sub@example.invalid"
        $created.PrivateOutputPath | Should -Be "$private/export.mobileconfig"
        $created.ReadbackOnUnknown | Should -BeTrue
        $status = & $command @operator -Action Status
        $status.Action | Should -Be Status
        $status.ContainsKey('Serial') | Should -BeFalse
        { & $command @operator -Action Status -PrivateDirectory relative } | Should -Throw '*absolute*'
    }
}
