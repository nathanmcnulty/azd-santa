#Requires -Version 7.6
Describe 'Explicit retention endpoint administrator entry' {
    BeforeAll {
        $root = Split-Path $PSScriptRoot -Parent
        $entry = Join-Path $root 'experiments/server/Invoke-SantaRetentionEndpointPreparation.ps1'
        Import-Module (Join-Path $root 'experiments/vm/PrivateStorageEndpointUpdate.psm1')
        Import-Module (Join-Path $root 'experiments/server/BackupStoreSelection.psm1')
    }

    BeforeEach {
        $operator = @{
            TenantId = [guid]::NewGuid()
            SubscriptionId = [guid]::NewGuid()
            SourceEnvironment = 'source'
            SourceVmInstanceId = [guid]::NewGuid()
            SourceAttemptDirectory = Join-Path $TestDrive ([guid]::NewGuid().ToString())
            VerifierEnvironment = 'verifier'
            VerifierVmInstanceId = [guid]::NewGuid()
            VerifierAttemptDirectory = Join-Path $TestDrive ([guid]::NewGuid().ToString())
            Location = 'westus2'
            BackupResourceGroupName = 'independent-store'
            BackupStoreName = 'independentstore'
            OwnershipId = [guid]::NewGuid()
        }

        Mock Import-Module { throw 'Unexpected module import' }
        Mock Import-Module {} -ParameterFilter {
            $Name -match '(PrivateStorageEndpointUpdate|BackupStoreSelection)\.psm1$'
        }
        Mock Set-SantaPrivateStorageEndpoint {
            $Apply | Should -BeTrue
            if (Test-Path -LiteralPath $AttemptDirectory) { throw 'Attempt already reserved' }
            $null = New-Item -ItemType Directory -Path $AttemptDirectory
            $VmInstanceId.ToString() | Set-Content (Join-Path $AttemptDirectory 'instance')
            [pscustomobject]@{ state = 'unknown'; desiredStateObserved = $false }
        }
        Mock Get-SantaPrivateStorageEndpointUpdate {
            $ReadArm | Should -BeTrue
            (Get-Content (Join-Path $AttemptDirectory 'instance')) | Should -BeExactly $VmInstanceId.ToString()
            [pscustomobject]@{
                state = 'unknown'
                desiredStateObserved = Test-Path -LiteralPath (Join-Path $AttemptDirectory 'ready')
                pastPutResultProven = $false
            }
        }
        Mock Get-SantaBackupStoreSelection {
            $ReadArm | Should -BeTrue
            [pscustomobject]@{ scope = 'cached-arm-backup-store-selection-v1'; status = 'selected' }
        }
    }

    It 'defaults to disabled even with complete inputs and imports nothing' {
        (& $entry @operator).state | Should -BeExactly 'disabled'
        Should -Invoke Import-Module -Times 0 -Exactly
        Should -Invoke Set-SantaPrivateStorageEndpoint -Times 0 -Exactly
        Should -Invoke Get-SantaPrivateStorageEndpointUpdate -Times 0 -Exactly
        Should -Invoke Get-SantaBackupStoreSelection -Times 0 -Exactly
    }

    It 'rejects aliased attempt paths and duplicate instances before dispatch' {
        $validPath = $operator.VerifierAttemptDirectory
        $operator.VerifierAttemptDirectory = Join-Path $operator.SourceAttemptDirectory '../' |
            Join-Path -ChildPath ([IO.Path]::GetFileName($operator.SourceAttemptDirectory))
        { & $entry @operator -Action ApplySource } | Should -Throw '*distinct, non-nested*'
        $operator.VerifierAttemptDirectory = $validPath
        $operator.VerifierVmInstanceId = $operator.SourceVmInstanceId
        { & $entry @operator -Action ApplySource } | Should -Throw '*distinct environments and VM instances*'
        Should -Invoke Import-Module -Times 0 -Exactly
    }

    It '<Action> rejects omitted and empty <Identity> before import or dispatch' -ForEach @(
        @{ Action = 'ApplySource'; Identity = 'VerifierVmInstanceId' }
        @{ Action = 'ApplyVerifier'; Identity = 'SourceVmInstanceId' }
        @{ Action = 'ApplySource'; Identity = 'SourceVmInstanceId' }
        @{ Action = 'ApplyVerifier'; Identity = 'VerifierVmInstanceId' }
        @{ Action = 'ApplySource'; Identity = 'TenantId' }
        @{ Action = 'ApplyVerifier'; Identity = 'SubscriptionId' }
        @{ Action = 'Observe'; Identity = 'OwnershipId' }
    ) {
        $expected = if ($Identity -eq 'OwnershipId') { '*retained ownership GUID*' } else { '*tenant, subscription and two distinct*' }
        $operator.Remove($Identity)
        { & $entry @operator -Action $Action } | Should -Throw $expected
        $operator[$Identity] = [guid]::Empty
        { & $entry @operator -Action $Action } | Should -Throw $expected
        Should -Invoke Import-Module -Times 0 -Exactly
        Should -Invoke Set-SantaPrivateStorageEndpoint -Times 0 -Exactly
        Should -Invoke Get-SantaPrivateStorageEndpointUpdate -Times 0 -Exactly
        Should -Invoke Get-SantaBackupStoreSelection -Times 0 -Exactly
    }

    It 'prepares each target separately and resumes unknown attempts with fresh readback' {
        (& $entry @operator -Action ApplySource).state | Should -BeExactly 'unknown'
        Should -Invoke Set-SantaPrivateStorageEndpoint -Times 1 -Exactly -ParameterFilter {
            $EnvironmentName -ceq 'source' -and $VmInstanceId -eq $operator.SourceVmInstanceId -and
            $AttemptDirectory -ceq $operator.SourceAttemptDirectory -and $TenantId -eq $operator.TenantId -and
            $SubscriptionId -eq $operator.SubscriptionId
        }
        (Test-Path -LiteralPath $operator.VerifierAttemptDirectory) | Should -BeFalse
        $pending = & $entry @operator -Action Observe
        $pending.state | Should -BeExactly 'pending'
        $pending.source.state | Should -BeExactly 'unknown'
        $pending.verifier.state | Should -BeExactly 'not-started'
        $pending.selection | Should -BeNullOrEmpty

        $null = New-Item -Path (Join-Path $operator.SourceAttemptDirectory 'ready')
        (& $entry @operator -Action ApplyVerifier).state | Should -BeExactly 'unknown'
        Should -Invoke Set-SantaPrivateStorageEndpoint -Times 1 -Exactly -ParameterFilter {
            $EnvironmentName -ceq 'verifier' -and $VmInstanceId -eq $operator.VerifierVmInstanceId -and
            $AttemptDirectory -ceq $operator.VerifierAttemptDirectory
        }
        (& $entry @operator -Action Observe).state | Should -BeExactly 'pending'
        Should -Invoke Get-SantaBackupStoreSelection -Times 0 -Exactly

        $verifierReady = Join-Path $operator.VerifierAttemptDirectory 'ready'
        $null = New-Item -Path $verifierReady
        $ready = & $entry @operator -Action Observe
        $ready.state | Should -BeExactly 'selected'
        $ready.source.state | Should -BeExactly 'unknown'
        $ready.verifier.pastPutResultProven | Should -BeFalse
        Should -Invoke Get-SantaBackupStoreSelection -Times 1 -Exactly -ParameterFilter {
            $ReadArm -and $SourceVmInstanceId -eq $operator.SourceVmInstanceId -and
            $VerifierVmInstanceId -eq $operator.VerifierVmInstanceId -and $OwnershipId -eq $operator.OwnershipId -and
            $BackupStoreName -ceq $operator.BackupStoreName -and $BackupResourceGroupName -ceq $operator.BackupResourceGroupName
        }

        Remove-Item -LiteralPath $verifierReady
        (& $entry @operator -Action Observe).state | Should -BeExactly 'pending'
        Should -Invoke Get-SantaBackupStoreSelection -Times 1 -Exactly
        Should -Invoke Set-SantaPrivateStorageEndpoint -Times 2 -Exactly
        { & $entry @operator -Action ApplyVerifier } | Should -Throw '*already reserved*'
    }
}
