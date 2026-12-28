#Requires -Version 7.6
Describe 'Temporary Zentral server orchestration' {
    BeforeAll {
        $vm = New-Item -ItemType Directory -Path "$TestDrive/vm"
        $server = New-Item -ItemType Directory -Path "$TestDrive/server"
        $command = "$vm/Invoke-SantaZentralServer.ps1"
        Copy-Item "$PSScriptRoot/../experiments/vm/Invoke-SantaZentralServer.ps1" $command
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
    if ($Arguments -join ' ' -notlike 'group exists --subscription 12345678-1234-5678-abcd-012345678901 --name rg-azd-santa-vm-*') { throw 'wrong group lookup' }
    $Arguments[-1] -eq 'rg-azd-santa-vm-used'
}
function Invoke-PrivateAzd($Arguments,[switch]$Json,[switch]$SingleDocument) {
    if (!$Json) {
        if ($Arguments[0] -eq 'up' -and $Arguments -contains 'fail') { throw 'hidden details' }
        return $Arguments -join ' '
    }
    $script:lab = $Arguments[3]
    $entra = if ($script:lab -eq 'localonly') { 'false' } else { 'true' }
    $envName = if ($script:lab -eq 'wrong') { 'other' } else { $script:lab }
    @{AZURE_ENV_NAME=$envName; SANTA_PRIVATE_BACKEND_INSTALL='true'; SANTA_PRIVATE_HTTPS_ORIGIN='true'
      SANTA_PRIVATE_ENTRA=$entra; SANTA_OPERATOR_BINDING_PATH="$PSScriptRoot/operator-binding-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json"}
}
function Get-PrivateEnvironmentDirectory { $PSScriptRoot }
function Read-PrivateVmStatusFile { '{}' }
function Get-SantaPrivateVmDeploymentTarget { @{VmId='vm';VmInstanceId='abc'} }
function Assert-PrivateStatusBinding($Binding,$Target) {
    if ($Binding.VmInstanceId -ne $Target.VmInstanceId) { throw 'VM mismatch' }
}
function Get-PrivateVmStatus { 'deallocated' }
function ConvertFrom-PrivateVmStatusJson {
    $origin = if ($script:lab -eq 'school') { 'https://santa-1234567812345678-school-vm.westus2.cloudapp.azure.com' } else { 'https://lab.example' }
    @{SubscriptionId='12345678-1234-5678-abcd-012345678901';VmId='vm';EnvironmentName=$script:lab; VmInstanceId='abc'; TenantId='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'; Origin=$origin} }
function Assert-SantaPrivateDestination {}
function Assert-SantaSetupBinding {}
function Assert-PrivateProvisionedVmOutputs {}
function Assert-TestApproval($binding) {
    if ($binding.Origin -cnotin 'https://lab.example','https://santa-1234567812345678-school-vm.westus2.cloudapp.azure.com' -or $binding.VmInstanceId -cne 'abc') { throw 'Missing approval' }
}
function Get-PrivateVmHeldHttpsReadiness($EnvironmentName,$ApprovedBinding) {
    Assert-TestApproval $ApprovedBinding
    @{acme_empty=($EnvironmentName -ne 'full')}
}
function Invoke-PrivateVmHeldCertificateTrial($EnvironmentName,$Mode,$ApprovedBinding) {
    Assert-TestApproval $ApprovedBinding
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
    }
    It 'deallocates and retires using the saved instance' {
        'param($TenantId,$SubscriptionId,$EnvironmentName,$VmInstanceId) "$EnvironmentName $VmInstanceId"' | Set-Content "$vm/Remove-SantaVmLab.ps1"
        (& $command lab01 -Action Stop -Confirm:$false) | Should -Be deallocated
        (& $command lab01 -Action Retire -Confirm:$false) | Should -Be 'lab01 abc'
        { & $command localonly -Action Retire } | Should -Throw '*Entra HTTPS lab*'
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
    It 'issues only for empty storage and passes through the restricted source' {
        (& $command empty -Action Certificate -Confirm:$false) | Should -Be 'empty Issue'
        (& $command full -Action Certificate -Confirm:$false).acme_empty | Should -BeFalse
        (& $command lab01 -Action Open -SourceCidr 192.0.2.1/32 -Confirm:$false) | Should -Be 'lab01 192.0.2.1/32'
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
