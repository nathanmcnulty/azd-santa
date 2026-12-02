#Requires -Version 7.6
BeforeDiscovery {
    Import-Module (Join-Path (Split-Path $PSScriptRoot -Parent) 'experiments/vm/PrivateVmInstall.psm1') -Force
}

Describe 'Optional nested VM status' {
    InModuleScope PrivateVmInstall {
        BeforeEach {
            $script:subscription = '11111111-1111-4111-8111-111111111111'
            $script:tenant = '22222222-2222-4222-8222-222222222222'
            $script:instance = '33333333-3333-4333-8333-333333333333'
            $script:group = 'rg-azd-santa-vm-synthetic'
            $script:arm = "/subscriptions/$subscription"
            $script:vmId = "$arm/resourceGroups/$group/providers/Microsoft.Compute/virtualMachines/vm-santa-lab"
            $script:deploymentId = "$arm/providers/Microsoft.Resources/deployments/synthetic"
            $script:values = @{
                AZURE_ENV_NAME = 'synthetic'; AZURE_SUBSCRIPTION_ID = $subscription; AZURE_TENANT_ID = $tenant
                AZURE_RESOURCE_GROUP = $group; SANTA_VM_NAME = 'vm-santa-lab'; SANTA_VM_RESOURCE_ID = $vmId
                SANTA_VM_INSTANCE_ID = $instance; SANTA_VM_DEPLOYMENT_ID = $deploymentId
                SECRET = 'never-print-this'
            }
            $tags = @{ 'azd-solution' = 'azd-santa'; purpose = 'synthetic-vm-lab'; 'azd-env-name' = 'synthetic' }
            $script:account = @{ id = $subscription; tenantId = $tenant; state = 'Enabled' }
            $script:groupResponse = @{ id = "$arm/resourceGroups/$group"; tags = $tags }
            $script:vm = @{ id = $vmId; vmId = $instance; tags = $tags.Clone(); provisioningState = 'Succeeded' }
            $outputs = @{}
            foreach ($key in @('AZURE_RESOURCE_GROUP', 'SANTA_VM_NAME', 'SANTA_VM_RESOURCE_ID', 'SANTA_VM_INSTANCE_ID', 'SANTA_VM_DEPLOYMENT_ID')) {
                $outputs[$key] = @{ value = $values[$key] }
            }
            $script:deployment = @{ id = $deploymentId; properties = @{ provisioningState = 'Succeeded'; outputs = $outputs } }
            $script:view = @{ id = $vmId; vmId = $instance; instanceView = @{ statuses = @(
                @{ code = 'PowerState/deallocated'; message = 'never-print-this' }, @{ code = 'ProvisioningState/succeeded' }
            ) } }
            $script:reads = [Collections.Generic.List[string]]::new()
            $script:directory = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
            $null = [IO.Directory]::CreateDirectory($directory)
            Mock Get-PrivateEnvironmentDirectory { $script:directory }
            Mock Invoke-PrivateAzd {
                if (($Arguments -join ' ') -cne 'env get-values --environment synthetic --output json' -or
                    -not $Json -or -not $SingleDocument) { throw 'Unexpected azd operation.' }
                $script:values
            }
            Mock Invoke-PrivateAzure {
                $command = $Arguments -join ' '
                $script:reads.Add($command)
                if (-not $SingleDocument) { throw 'Expected a single response document.' }
                switch -CaseSensitive ($command) {
                    "account show --subscription $script:subscription" { $script:account }
                    "group show --subscription $script:subscription --name $script:group" { $script:groupResponse }
                    "vm show --subscription $script:subscription --resource-group $script:group --name vm-santa-lab" { $script:vm }
                    "deployment sub show --subscription $script:subscription --name synthetic" { $script:deployment }
                    "deployment group show --resource-group $script:group --subscription $script:subscription --name synthetic" { $script:deployment }
                    "vm get-instance-view --subscription $script:subscription --resource-group $script:group --name vm-santa-lab" { $script:view }
                    default { throw 'Unexpected Azure operation.' }
                }
            }
            Mock Send-PrivateInstallCommand { throw 'Unexpected guest execution.' }
        }

        AfterEach {
            Should -Invoke Send-PrivateInstallCommand -Times 0 -Exactly
            $reads -join ' ' | Should -Not -Match 'run-command|auto-shutdown|\b(start|stop|deallocate|write|update|create|delete)\b'
        }

        It 'reads the exact target once and returns a sanitized deallocation snapshot' {
            $result = Get-PrivateVmStatus synthetic
            $result.Check | Should -BeExactly 'verified'
            $result.PowerState | Should -BeExactly 'deallocated'
            $result.Allocation | Should -BeExactly 'deallocated'
            $result.SavedEvidence | Should -BeExactly 'unconfirmed'
            $reads.Count | Should -Be 5
            Should -Invoke Invoke-PrivateAzd -Times 1 -Exactly
            Should -Invoke Invoke-PrivateAzure -Times 1 -Exactly -ParameterFilter { $Arguments[1] -ceq 'get-instance-view' }
            @(Get-ChildItem -LiteralPath $directory -Force).Count | Should -Be 0
            $result | ConvertTo-Json | Should -Not -Match 'never-print-this|/subscriptions|synthetic'
        }

        It 'binds a group-scoped deployment only within the selected group' {
            $id = "$arm/resourceGroups/$group/providers/Microsoft.Resources/deployments/synthetic"
            $values.SANTA_VM_DEPLOYMENT_ID = $id
            $deployment.id = $id
            $deployment.properties.outputs.SANTA_VM_DEPLOYMENT_ID.value = $id
            $values.Remove('AZURE_TENANT_ID')
            (Get-PrivateVmStatus synthetic).Allocation | Should -BeExactly 'deallocated'
            $reads[3] | Should -BeExactly "deployment group show --resource-group $group --subscription $subscription --name synthetic"
        }

        It 'reports <Power> as <Allocation>' -TestCases @(
            @{ Power = 'stopped'; Allocation = 'allocated' }
            @{ Power = 'running'; Allocation = 'allocated' }
            @{ Power = 'deallocating'; Allocation = 'unknown' }
            @{ Power = 'Deallocated'; Allocation = 'unknown' }
        ) {
            $view.instanceView.statuses[0].code = "PowerState/$Power"
            (Get-PrivateVmStatus synthetic).Allocation | Should -BeExactly $Allocation
        }

        It 'rejects <Case> before instance view' -TestCases @(
            @{ Case = 'missing-outputs'; ExpectedReads = 0 }
            @{ Case = 'foreign-group'; ExpectedReads = 0 }
            @{ Case = 'unsafe-deployment'; ExpectedReads = 0 }
            @{ Case = 'foreign-subscription'; ExpectedReads = 1 }
            @{ Case = 'foreign-tenant'; ExpectedReads = 1 }
            @{ Case = 'wrong-group-tag'; ExpectedReads = 2 }
            @{ Case = 'malformed-vm'; ExpectedReads = 3 }
            @{ Case = 'replaced-vm'; ExpectedReads = 3 }
            @{ Case = 'wrong-deployment-output'; ExpectedReads = 4 }
        ) {
            switch ($Case) {
                'missing-outputs' { $values.Remove('SANTA_VM_INSTANCE_ID') }
                'foreign-group' { $values.AZURE_RESOURCE_GROUP = 'foreign' }
                'unsafe-deployment' { $values.SANTA_VM_DEPLOYMENT_ID = "$arm/providers/Microsoft.Resources/deployments/.." }
                'foreign-subscription' { $account.id = $tenant }
                'foreign-tenant' { $account.tenantId = $subscription }
                'wrong-group-tag' { $groupResponse.tags['azd-env-name'] = 'foreign' }
                'malformed-vm' { $vm.id = @($vmId) }
                'replaced-vm' { $vm.vmId = $tenant }
                'wrong-deployment-output' { $deployment.properties.outputs.SANTA_VM_INSTANCE_ID.value = $tenant }
            }
            (Get-PrivateVmStatus synthetic).Allocation | Should -BeExactly 'unknown'
            $reads.Count | Should -Be $ExpectedReads
            Should -Invoke Invoke-PrivateAzure -Times 0 -Exactly -ParameterFilter { $Arguments[1] -ceq 'get-instance-view' }
        }

        It 'rejects malformed environment names before invoking either CLI' {
            (Get-PrivateVmStatus '--help').Allocation | Should -BeExactly 'unknown'
            Should -Invoke Invoke-PrivateAzd -Times 0 -Exactly
            Should -Invoke Invoke-PrivateAzure -Times 0 -Exactly
        }

        It 'does not trust <Case> instance view data' -TestCases @(
            @{ Case = 'wrong-arm-id' }, @{ Case = 'wrong-immutable-id' }, @{ Case = 'missing-immutable-id' },
            @{ Case = 'duplicate-power' }, @{ Case = 'bare-power-token' }, @{ Case = 'malformed-power' }, @{ Case = 'missing-power' },
            @{ Case = 'non-array-statuses' }
        ) {
            switch ($Case) {
                'wrong-arm-id' { $view.id = 'never-print-this' }
                'wrong-immutable-id' { $view.vmId = $tenant }
                'missing-immutable-id' { $view.Remove('vmId') }
                'bare-power-token' { $view.instanceView.statuses += @{ code = 'PowerState' } }
                'duplicate-power' { $view.instanceView.statuses += @{ code = 'PowerState/running' } }
                'malformed-power' { $view.instanceView.statuses += @{ code = @('PowerState/deallocated') } }
                'missing-power' { $view.instanceView.statuses[0].code = 'never-print-this' }
                'non-array-statuses' { $view.instanceView.statuses = @{ code = 'PowerState/deallocated' } }
            }
            $result = Get-PrivateVmStatus synthetic
            $result.Check | Should -BeExactly 'azure-instance-view'
            $result.Allocation | Should -BeExactly 'unknown'
            $result.PowerState | Should -BeExactly 'unknown'
            $result | ConvertTo-Json | Should -Not -Match 'never-print-this|/subscriptions'
        }

        It 'reports only validated paired local evidence and rejects stale and missing evidence' {
            $suffix = 'a' * 32
            $path = Join-Path $directory "operator-binding-$suffix.json"
            $receiptPath = Join-Path $directory "installation-$suffix.json"
            $values.SANTA_OPERATOR_BINDING_PATH = $path
            $binding = @{
                TenantId = $tenant; SubscriptionId = $subscription; EnvironmentName = 'synthetic'
                ResourceGroup = $group; VmName = 'vm-santa-lab'; VmId = $vmId; VmInstanceId = $instance
                ImageId = 'sha256:' + ('b' * 64); ComposeSha256 = 'c' * 64
                ComposePath = '/var/lib/azd-santa-qualification/private/compose.json'; Origin = 'https://private.invalid'
            }
            $receipt = @{ schemaVersion = 1; scope = 'azd-santa-backend-installation'
                state = 'installed'; deploymentId = $deploymentId; outputs = $binding }
            $binding | ConvertTo-Json -Compress | Set-Content -NoNewline -LiteralPath $path
            (Get-PrivateVmStatus synthetic).SavedEvidence | Should -BeExactly 'unconfirmed'
            $receipt | ConvertTo-Json -Compress | Set-Content -NoNewline -LiteralPath $receiptPath
            $hashes = Get-FileHash -LiteralPath $path, $receiptPath
            $result = Get-PrivateVmStatus synthetic
            $result.SavedEvidence | Should -BeExactly 'matching-local-receipt-and-binding'
            $result | ConvertTo-Json | Should -Not -Match 'private.invalid|compose.json|operator-binding'
            (Get-FileHash -LiteralPath $path, $receiptPath).Hash | Should -Be $hashes.Hash
            $receipt.deploymentId += '-stale'
            $receipt | ConvertTo-Json -Compress | Set-Content -NoNewline -LiteralPath $receiptPath
            (Get-PrivateVmStatus synthetic).SavedEvidence | Should -BeExactly 'unconfirmed'
        }
    }
}

Describe 'Raw Azure CLI response at the status reader boundary' {
    InModuleScope PrivateVmInstall {
        It 'rejects duplicate <Property> before PowerShell parses the response' -TestCases @(
            @{ Property = 'code'; Raw = '{"vmId":"selected","instanceView":{"statuses":[{"code":"PowerState/running","code":"PowerState/deallocated"}]}}' }
            @{ Property = 'vmId'; Raw = '{"vmId":"never-print-this","vmId":"selected","instanceView":{"statuses":[{"code":"PowerState/deallocated"}]}}' }
        ) {
            # Replace only the CLI. Exercise the reader and its raw JSON boundary.
            function az { $rawCliResponse }
            $LASTEXITCODE = 0
            $rawCliResponse = '{"vmId":"selected","instanceView":{"statuses":[{"code":"PowerState/deallocated"}]}}'
            $arguments = @('vm', 'get-instance-view')
            (Invoke-PrivateAzure -Arguments $arguments -SingleDocument).vmId | Should -BeExactly 'selected'
            $rawCliResponse = $Raw
            { Invoke-PrivateAzure -Arguments $arguments -SingleDocument } |
                Should -Throw -ExpectedMessage 'Selected Azure response was not complete JSON; inspect same operation.'
        }
    }
}
