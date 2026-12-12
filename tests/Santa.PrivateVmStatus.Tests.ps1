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
                ConvertFrom-PrivateVmStatusJson ($script:values | ConvertTo-Json -Depth 12 -Compress -EscapeHandling EscapeNonAscii)
            }
            Mock Invoke-PrivateAzure {
                $command = $Arguments -join ' '
                $script:reads.Add($command)
                if (-not $SingleDocument) { throw 'Expected a single response document.' }
                $response = switch -CaseSensitive ($command) {
                    "account show --subscription $script:subscription" { $script:account }
                    "group show --subscription $script:subscription --name $script:group" { $script:groupResponse }
                    "vm show --subscription $script:subscription --resource-group $script:group --name vm-santa-lab" { $script:vm }
                    "deployment sub show --subscription $script:subscription --name synthetic" { $script:deployment }
                    "deployment group show --resource-group $script:group --subscription $script:subscription --name synthetic" { $script:deployment }
                    "vm get-instance-view --subscription $script:subscription --resource-group $script:group --name vm-santa-lab" { $script:view }
                    default { throw 'Unexpected Azure operation.' }
                }
                ConvertFrom-PrivateVmStatusJson ($response | ConvertTo-Json -Depth 12 -Compress -EscapeHandling EscapeNonAscii)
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

        It 'accepts az deployment sub show output casing and stops before instance view on ambiguous names' {
            $outputs = ConvertFrom-PrivateVmStatusJson '{}'
            foreach ($key in @('azurE_RESOURCE_GROUP', 'santA_VM_DEPLOYMENT_ID', 'santA_VM_INSTANCE_ID', 'santA_VM_NAME', 'santA_VM_RESOURCE_ID')) {
                $outputs.Add($key, @{ value = $values[$key.ToUpperInvariant()] })
            }
            $deployment.properties.outputs = $outputs
            (Get-PrivateVmStatus synthetic).Check | Should -BeExactly 'verified'
            $reads.Count | Should -Be 5
            $reads[4] | Should -BeExactly "vm get-instance-view --subscription $subscription --resource-group $group --name vm-santa-lab"

            foreach ($alternate in @('SANTA_VM_NAME', 'santa_vm_name', "santA_VM_NAME`n", "santA_VM_$([char]0xAD)NAME")) {
                $outputs.Add($alternate, @{ value = 'vm-santa-lab' })
                $reads.Clear()
                $result = Get-PrivateVmStatus synthetic
                $result.Check | Should -BeExactly 'azure-deployment'
                $result.Allocation | Should -BeExactly 'unknown'
                $reads.Count | Should -Be 4
                $reads[3] | Should -BeExactly "deployment sub show --subscription $subscription --name synthetic"
                $outputs.Remove($alternate)
            }
        }

        It 'binds a group-scoped deployment only within the selected group' {
            $id = "$arm/resourceGroups/$group/providers/Microsoft.Resources/deployments/synthetic"
            $values.SANTA_VM_DEPLOYMENT_ID = $id.Replace('/resourceGroups/', '/RESOURCEGROUPS/')
            $deployment.id = $id
            $deployment.properties.outputs.SANTA_VM_DEPLOYMENT_ID.value = $id
            $values.Remove('AZURE_TENANT_ID')
            (Get-PrivateVmStatus synthetic).Allocation | Should -BeExactly 'deallocated'
            $reads.Count | Should -Be 5
            $reads[3] | Should -BeExactly "deployment group show --resource-group $group --subscription $subscription --name synthetic"
        }

        It 'accepts mixed-case Azure identifiers through exactly five selected reads' {
            $values.AZURE_RESOURCE_GROUP = $group.ToUpperInvariant()
            $values.SANTA_VM_NAME = 'VM-SANTA-LAB'
            $values.SANTA_VM_RESOURCE_ID = $vmId.ToUpperInvariant()
            $values.SANTA_VM_DEPLOYMENT_ID = $deploymentId.Replace('/subscriptions/', '/SUBSCRIPTIONS/')
            $groupResponse.id = $groupResponse.id.ToUpperInvariant()
            $vm.id = $vmId.ToLowerInvariant()
            $view.id = $vmId.ToUpperInvariant()
            (Get-PrivateVmStatus synthetic).Allocation | Should -BeExactly 'deallocated'
            $reads.Count | Should -Be 5
        }

        It 'rejects corrupt <Field> at its read boundary' -TestCases @(
            @{ Field = 'environment'; ReadCount = 0 }
            @{ Field = 'tenant-output'; ReadCount = 0 }
            @{ Field = 'provisioned-group'; ReadCount = 0 }
            @{ Field = 'account-state'; ReadCount = 1 }
            @{ Field = 'account-tenant'; ReadCount = 1 }
            @{ Field = 'group-tag'; ReadCount = 2 }
            @{ Field = 'vm-instance'; ReadCount = 3 }
            @{ Field = 'deployment-state'; ReadCount = 4 }
            @{ Field = 'deployment-output-group'; ReadCount = 4 }
            @{ Field = 'instance-view-arm-id'; ReadCount = 5 }
            @{ Field = 'instance-view-vm-id'; ReadCount = 5 }
            @{ Field = 'power-state'; ReadCount = 5 }
        ) {
            $location = switch ($Field) {
                'environment' { @{ Object = $values; Key = 'AZURE_ENV_NAME' } }
                'tenant-output' { @{ Object = $values; Key = 'AZURE_TENANT_ID' } }
                'provisioned-group' { @{ Object = $values; Key = 'AZURE_RESOURCE_GROUP' } }
                'account-state' { @{ Object = $account; Key = 'state' } }
                'account-tenant' { @{ Object = $account; Key = 'tenantId' } }
                'group-tag' { @{ Object = $groupResponse.tags; Key = 'azd-env-name' } }
                'vm-instance' { @{ Object = $vm; Key = 'vmId' } }
                'deployment-state' { @{ Object = $deployment.properties; Key = 'provisioningState' } }
                'deployment-output-group' { @{ Object = $deployment.properties.outputs.AZURE_RESOURCE_GROUP; Key = 'value' } }
                'instance-view-arm-id' { @{ Object = $view; Key = 'id' } }
                'instance-view-vm-id' { @{ Object = $view; Key = 'vmId' } }
                'power-state' { @{ Object = $view.instanceView.statuses[0]; Key = 'code' } }
            }
            $original = $location.Object[$location.Key]
            foreach ($character in @([char]0, [char]0xAD, [char]10)) {
                $location.Object[$location.Key] = if ($Field -eq 'power-state' -and $character -ne [char]10) {
                    $original.Insert(5, $character)
                } else { $original + $character }
                $reads.Clear()
                $result = Get-PrivateVmStatus synthetic
                $result.PowerState | Should -BeExactly 'unknown'
                $result.Allocation | Should -BeExactly 'unknown'
                $reads.Count | Should -Be $ReadCount
                $result | ConvertTo-Json | Should -Not -Match 'never-print-this|/subscriptions|synthetic'
            }
        }

        It 'rejects an ambiguous consumed property alongside the exact spelling' {
            $script:view = ConvertFrom-PrivateVmStatusJson ($view | ConvertTo-Json -Depth 8 -Compress)
            foreach ($alternate in @('VMID', "vmId$([char]0)", "vm$([char]0xAD)Id", "vmId`n")) {
                $view.Add($alternate, $instance)
                $reads.Clear()
                (Get-PrivateVmStatus synthetic).Allocation | Should -BeExactly 'unknown'
                $reads.Count | Should -Be 5
                $view.Remove($alternate)
            }
        }

        It 'does not let a JSON Keys property conceal an ambiguous account identity' {
            $raw = '{"id":"{0}","ID":"{1}","tenantId":"{1}","state":"Enabled","Keys":["id","tenantId","state"]}'
            $script:account = ConvertFrom-PrivateVmStatusJson ($raw.Replace('{0}', $subscription).Replace('{1}', $tenant))
            $result = Get-PrivateVmStatus synthetic
            $result.Allocation | Should -BeExactly 'unknown'
            $reads | Should -Be @("account show --subscription $subscription")
        }

        It 'reports <Power> as <Allocation>' -TestCases @(
            @{ Power = 'deallocated'; Allocation = 'deallocated' }
            @{ Power = 'stopped'; Allocation = 'allocated' }
            @{ Power = 'running'; Allocation = 'allocated' }
            @{ Power = 'deallocating'; Allocation = 'unknown' }
            @{ Power = 'Deallocated'; Allocation = 'unknown' }
        ) {
            $view.instanceView.statuses[0].code = "PowerState/$Power"
            $result = Get-PrivateVmStatus synthetic
            $result.Allocation | Should -BeExactly $Allocation
            $result.PowerState | Should -BeExactly $(if ($Allocation -eq 'unknown') { 'unknown' } else { $Power })
            $reads.Count | Should -Be 5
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
            @{ Case = 'duplicate-power' }, @{ Case = 'bare-power-token' }, @{ Case = 'case-corrupted-sibling' }, @{ Case = 'malformed-power' }, @{ Case = 'missing-power' },
            @{ Case = 'non-array-statuses' }
        ) {
            switch ($Case) {
                'wrong-arm-id' { $view.id = 'never-print-this' }
                'wrong-immutable-id' { $view.vmId = $tenant }
                'missing-immutable-id' { $view.Remove('vmId') }
                'case-corrupted-sibling' { $view.instanceView.statuses += @{ code = 'powerstate/running' } }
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
            $binding.VmId = $vmId.ToUpperInvariant()
            $receipt.outputs = $binding.Clone()
            $receipt.outputs.VmId = $vmId.ToLowerInvariant()
            $binding | ConvertTo-Json -Compress | Set-Content -NoNewline -LiteralPath $path
            $receipt | ConvertTo-Json -Compress | Set-Content -NoNewline -LiteralPath $receiptPath
            (Get-PrivateVmStatus synthetic).SavedEvidence | Should -BeExactly 'matching-local-receipt-and-binding'

            $receipt['Keys'] = @('schemaVersion', 'scope', 'state', 'deploymentId', 'outputs')
            $receipt | ConvertTo-Json -Compress | Set-Content -NoNewline -LiteralPath $receiptPath
            $status = Get-PrivateVmStatus synthetic
            $status.SavedEvidence | Should -BeExactly 'unconfirmed'
            $status.Allocation | Should -BeExactly 'deallocated'
            $receipt.Remove('Keys')

            foreach ($character in @([char]0, [char]0xAD, [char]10)) {
                foreach ($key in @('EnvironmentName', 'VmId', 'ImageId', 'ComposePath', 'ComposeSha256', 'Origin')) {
                    $badBinding = $binding.Clone()
                    $badBinding[$key] += $character
                    $receipt.outputs = $badBinding
                    $badBinding | ConvertTo-Json -Compress -EscapeHandling EscapeNonAscii | Set-Content -NoNewline -LiteralPath $path
                    $receipt | ConvertTo-Json -Compress -EscapeHandling EscapeNonAscii | Set-Content -NoNewline -LiteralPath $receiptPath
                    $status = Get-PrivateVmStatus synthetic
                    $status.SavedEvidence | Should -BeExactly 'unconfirmed' -Because "$key must be valid in each document"
                    $status.Allocation | Should -BeExactly 'deallocated'
                    $status | ConvertTo-Json | Should -Not -Match 'private.invalid|compose.json|operator-binding'
                }
                $receipt.outputs = $binding
                $binding | ConvertTo-Json -Compress | Set-Content -NoNewline -LiteralPath $path
                foreach ($key in @('scope', 'state', 'deploymentId')) {
                    $badReceipt = $receipt.Clone()
                    $badReceipt[$key] += $character
                    $badReceipt | ConvertTo-Json -Compress -EscapeHandling EscapeNonAscii | Set-Content -NoNewline -LiteralPath $receiptPath
                    (Get-PrivateVmStatus synthetic).SavedEvidence | Should -BeExactly 'unconfirmed'
                }
                $receipt | ConvertTo-Json -Compress | Set-Content -NoNewline -LiteralPath $receiptPath
                $values.SANTA_OPERATOR_BINDING_PATH = $path + $character
                $status = Get-PrivateVmStatus synthetic
                $status.SavedEvidence | Should -BeExactly 'unconfirmed'
                $status.Allocation | Should -BeExactly 'deallocated'
                $values.SANTA_OPERATOR_BINDING_PATH = $path
            }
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
