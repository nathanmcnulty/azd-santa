#Requires -Version 7.6
Describe 'Guided Zentral azd up' -Skip:$IsWindows {
    BeforeAll {
        $root = Split-Path $PSScriptRoot -Parent
        $vm = New-Item "$TestDrive/experiments/vm" -ItemType Directory -Force
        $null = New-Item "$TestDrive/experiments/server","$TestDrive/zentral" -ItemType Directory
        Copy-Item "$root/experiments/server/held_https_readiness.py" "$TestDrive/experiments/server"
        Copy-Item "$root/zentral/Start.ps1" "$TestDrive/zentral"
        $start = "$TestDrive/zentral/Start.ps1"
        @'
[CmdletBinding(SupportsShouldProcess)]
param($Action,$EnvironmentName,$SubscriptionId,$TenantId,$OperatorObjectId,$ExpectedAccount,$SourceCidr,
      $BackupKeyFile,$RestoreFrom,[switch]$RegisterOperator,[switch]$SetupSignIn,[switch]$ManagedSignIn,
      [switch]$ReadOnlyGroup,[switch]$KeepRunning)
if ($Action -eq 'Plan') { return @{Origin='https://example.invalid'} }
$steps.Add($PSBoundParameters)
if ($Action -eq 'Up' -and $failInstall) { throw 'install failed' }
'@ | Set-Content "$vm/Invoke-SantaZentralServer.ps1"
        function az {
            $global:LASTEXITCODE = 0
            if ($args[0] -eq 'account') {
                @{ id=$selectedSubscription; tenantId='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
                   environmentName='AzureCloud'; state='Enabled'; user=@{type='user';name='admin@example.org'} } | ConvertTo-Json
            } else {
                @{id='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';userPrincipalName=$resolved} | ConvertTo-Json
            }
        }
        $saved = $env:AZURE_ENV_NAME,$env:AZURE_SUBSCRIPTION_ID,$env:AZURE_LOCATION,$global:LASTEXITCODE
    }
    BeforeEach {
        $env:AZURE_ENV_NAME='school'
        $env:AZURE_SUBSCRIPTION_ID='11111111-1111-4111-8111-111111111111'
        $env:AZURE_LOCATION='westus2'
        $selectedSubscription = $env:AZURE_SUBSCRIPTION_ID
        $steps = [Collections.Generic.List[object]]::new()
        $failInstall = $false
        $resolved = 'admin@example.org'
        $answers = [Collections.Generic.Queue[string]]::new()
        Mock Read-Host { $answers.Dequeue() }
    }
    AfterAll {
        $env:AZURE_ENV_NAME,$env:AZURE_SUBSCRIPTION_ID,$env:AZURE_LOCATION,$global:LASTEXITCODE = $saved
    }
    It 'uses the selected administrator, managed sign-in and a single IP' {
        $resolved = 'operator@example.org'
        'operator@example.org','','','','1.1.1.1','yes' | ForEach-Object { $answers.Enqueue($_) }
        & $start
        $steps.Action | Should -Be @('Up','StartPortal')
        $steps[0].ExpectedAccount | Should -Be 'admin@example.org'
        $steps[0].OperatorObjectId | Should -Be 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
        $steps[0].ManagedSignIn | Should -BeTrue
        $steps[0].RegisterOperator | Should -BeTrue
        $steps[0].SetupSignIn | Should -BeTrue
        $steps[0].ReadOnlyGroup | Should -BeFalse
        $steps[0].KeepRunning | Should -BeFalse
        $steps[0].SourceCidr | Should -BeExactly '1.1.1.1/32'
        $steps[1].SourceCidr | Should -BeExactly '1.1.1.1/32'
    }
    It 'stops before setup if the resolved operator differs from the original' {
        { & $start -ReplacementName second -SubscriptionId $selectedSubscription -OriginalOperatorId cccccccc-cccc-cccc-cccc-cccccccccccc -RecoveryFile '/private/recovery.json' } | Should -Throw '*Entra user*'
        $steps.Count | Should -Be 0
    }
    It 'recovers in a fresh environment using the original subscription and file' {
        $original = $env:AZURE_SUBSCRIPTION_ID
        '','','1.1.1.1','y' | ForEach-Object { $answers.Enqueue($_) }
        & $start -OriginalOperatorId bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb -ReplacementName second -SubscriptionId $original -RecoveryFile '/private/recovery.json'
        $steps[0].EnvironmentName | Should -Be second
        $steps[0].SubscriptionId | Should -Be $original
        $steps[0].RestoreFrom | Should -BeExactly '/private/recovery.json'
        $steps[0].ContainsKey('BackupKeyFile') | Should -BeFalse
        $steps[1].EnvironmentName | Should -Be second
        $env:AZURE_ENV_NAME | Should -Be school
    }
    It 'forwards only the selected policy path for <choice>' -ForEach @(
        @{choice='2';key='BackupKeyFile';other='RestoreFrom'}
        @{choice='3';key='RestoreFrom';other='BackupKeyFile'}
    ) {
        '',$choice,'/private/key.json','y','y','1.1.1.1/32','y' | ForEach-Object { $answers.Enqueue($_) }
        & $start
        $steps[0][$key] | Should -Be '/private/key.json'
        $steps[0].ContainsKey($other) | Should -BeFalse
        $steps[0].KeepRunning | Should -BeTrue
        $steps[0].ReadOnlyGroup | Should -BeTrue
    }
    It 'does not deploy on <reason>' -ForEach @(
        @{reason='cancel';inputList=@('','','','','1.1.1.1','')}
        @{reason='invalid source';inputList=@('','','','','10.0.0.1','yes')}
        @{reason='wide source';inputList=@('','','','','1.1.1.1/24','yes')}
        @{reason='missing recovery file';inputList=@('','3','')}
        @{reason='unknown operator';inputList=@('unknown@example.org')}
        @{reason='invalid policy';inputList=@('','4')}
    ) {
        $inputList | ForEach-Object { $answers.Enqueue($_) }
        { & $start } | Should -Throw
        $steps.Count | Should -Be 0
    }
    It 'stops on a different subscription before asking for inputs' {
        $selectedSubscription = '22222222-2222-4222-8222-222222222222'
        { & $start } | Should -Throw '*selected subscription*'
        $steps.Count | Should -Be 0
    }
    It 'previews without creating a server or opening access' {
        '','','','','1.1.1.1' | ForEach-Object { $answers.Enqueue($_) }
        & $start -WhatIf
        $steps.Count | Should -Be 0
    }
    It 'refuses an existing server environment' {
        $env:AZURE_ENV_NAME = 'existing'
        $null = New-Item "$vm/.azure/existing" -ItemType Directory -Force
        { & $start } | Should -Throw '*environment exists*'
        $steps.Count | Should -Be 0
    }
    It 'does not open the portal after an uncertain installation' {
        $failInstall = $true
        '','','','','1.1.1.1','y' | ForEach-Object { $answers.Enqueue($_) }
        { & $start } | Should -Throw '*install failed*'
        $steps.Count | Should -Be 1
    }
}
