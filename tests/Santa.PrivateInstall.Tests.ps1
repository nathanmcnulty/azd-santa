#Requires -Version 7.6
BeforeDiscovery {
    Import-Module (Join-Path (Split-Path $PSScriptRoot -Parent) 'experiments/vm/PrivateVmInstall.psm1') -Force
}
Describe 'Optional private VM azd installation' {
    It 'allows initialization before key generation while retaining the actual host key gate' {
        $root = Split-Path $PSScriptRoot -Parent
        $outer = Get-Content (Join-Path $root 'experiments/vm/infra/main.bicep') -Raw
        $hostSource = Get-Content (Join-Path $root 'experiments/vm/infra/host.bicep') -Raw
        $hooks = Get-Content (Join-Path $root 'experiments/vm/azure.yaml') -Raw
        $outer | Should -Match "param sshPublicKey string = ''"
        $outer | Should -Not -Match '@minLength\(40\)'
        $hostSource | Should -Match '@minLength\(40\)\s+param sshPublicKey string\s'
        $hostSource | Should -Not -Match 'param sshPublicKey string\s*='
        $hooks | Should -Match '(?s)preprovision:.*?run: ./Install-PrivateBackend.ps1 -Phase preprovision'
        $hooks | Should -Not -Match '(?m)^  preup:'
        # Both lifecycle entry points use the same tested public-only/override
        # implementation. This structural check is not a real azd execution.
    }
    InModuleScope PrivateVmInstall {
        BeforeAll { $priorEnvironment = $env:AZURE_ENV_NAME; $env:AZURE_ENV_NAME = 'synthetic' }
        AfterAll { $env:AZURE_ENV_NAME = $priorEnvironment }
        BeforeEach {
            $script:values = @{ AZURE_ENV_NAME = 'synthetic'; SANTA_PRIVATE_BACKEND_INSTALL = 'true'
                AZURE_SUBSCRIPTION_ID = '11111111-1111-4111-8111-111111111111'; AZURE_RESOURCE_GROUP = 'rg-azd-santa-vm-synthetic'
                SANTA_VM_NAME = 'vm-santa-lab'; SANTA_VM_RESOURCE_ID = '/selected/vm'; SANTA_VM_INSTANCE_ID = '33333333-3333-4333-8333-333333333333'
                SANTA_VM_DEPLOYMENT_ID = '/subscriptions/11111111-1111-4111-8111-111111111111/providers/Microsoft.Resources/deployments/private-test' }
            $script:target = @{ TenantId = '22222222-2222-4222-8222-222222222222'; SubscriptionId = $script:values.AZURE_SUBSCRIPTION_ID
                EnvironmentName = 'synthetic'; ResourceGroup = $script:values.AZURE_RESOURCE_GROUP; VmName = 'vm-santa-lab'
                VmId = $script:values.SANTA_VM_RESOURCE_ID; VmInstanceId = $script:values.SANTA_VM_INSTANCE_ID }
            $script:privateDirectory = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
            [IO.Directory]::CreateDirectory($script:privateDirectory) | Out-Null
            Mock Get-PrivateEnvironmentDirectory { $script:privateDirectory }
            Mock Invoke-PrivateAzd { param($Arguments, $Json) if ($Json) { $script:values } }
            Mock Invoke-PrivateAzure { throw 'Unexpected Azure mutation.' }
            Mock Get-SantaPrivateVmDeploymentTarget { $script:target }
            Mock Get-SantaHttpsEndpointFacts { throw 'Unexpected HTTPS discovery.' }
            Mock Complete-SantaBackendInstallation { [pscustomobject]@{ Path = 'synthetic-binding' } }
            Mock Start-Sleep {}
        }
        It 'generates only a valid 3072-bit SSH public provisioning key' {
            $public = New-ProvisioningPublicKey
            $public | Should -Match '^ssh-rsa [A-Za-z0-9+/=]+ azd-private-provisioning-only$'
            $raw = [Convert]::FromBase64String($public.Split(' ')[1])
            $stream = [IO.MemoryStream]::new($raw)
            try {
                $parts = @()
                for ($i=0; $i -lt 3; $i++) {
                    $lengthBytes = [byte[]]::new(4); $stream.ReadExactly($lengthBytes)
                    [Array]::Reverse($lengthBytes); $length = [BitConverter]::ToUInt32($lengthBytes)
                    $value = [byte[]]::new($length); $stream.ReadExactly($value); $parts += ,$value
                }
                [Text.Encoding]::ASCII.GetString($parts[0]) | Should -Be 'ssh-rsa'
                $parts[2].Length | Should -Be 385 # Leading positive mpint byte + 384-byte RSA modulus.
                $stream.Position | Should -Be $stream.Length
            } finally { $stream.Dispose() }
            $public | Should -Not -Match 'PRIVATE KEY'
        }
        It 'preserves a user override and otherwise saves only stable public input automatically' {
            $script:values.SANTA_VM_SSH_PUBLIC_KEY = 'user-supplied-public-key'
            Invoke-PrivateVmAzdHook preprovision
            Should -Invoke Invoke-PrivateAzd -Times 0 -ParameterFilter { $Arguments[1] -eq 'set' }
            $script:values.Remove('SANTA_VM_SSH_PUBLIC_KEY')
            Invoke-PrivateVmAzdHook preprovision
            $path = Join-Path $script:privateDirectory 'provisioning-only.pub'
            $first = [IO.File]::ReadAllText($path)
            Invoke-PrivateVmAzdHook preprovision
            [IO.File]::ReadAllText($path) | Should -BeExactly $first
            @(Get-ChildItem $script:privateDirectory).Count | Should -Be 1
            Should -Invoke Invoke-PrivateAzure -Times 0
        }
        It 'requires an explicit Entra deployment before omitting auto-shutdown' {
            $script:values.SANTA_KEEP_RUNNING = 'true'
            { Invoke-PrivateVmAzdHook postprovision } | Should -Throw '*Continuous operation*'
            Should -Invoke Invoke-PrivateAzure -Times 0
        }
        It 'sets the exact host shutdown guard without installing the opt-in backend' {
            Mock Send-PrivateInstallCommand { throw 'Unexpected installer action.' }
            $script:shutdownCalls = @()
            Mock Invoke-PrivateAzure {
                $script:shutdownCalls += ,@($Arguments)
                @{ status = 'Enabled' }
            }
            $script:values.Remove('SANTA_PRIVATE_BACKEND_INSTALL')
            Invoke-PrivateVmAzdHook postprovision
            $script:values.SANTA_PRIVATE_BACKEND_INSTALL = 'false'
            $script:values.SANTA_PRIVATE_HTTPS_ORIGIN = 'false'
            Invoke-PrivateVmAzdHook postprovision
            $script:shutdownCalls.Count | Should -Be 2
            foreach ($call in $script:shutdownCalls) {
                $call[0] | Should -Be 'vm'
                $call[1] | Should -Be 'auto-shutdown'
                $call[3] | Should -Be $script:target.SubscriptionId
                $call[5] | Should -Be $script:target.ResourceGroup
                $call[7] | Should -Be $script:target.VmName
                $call[9] | Should -Match '^\d{4}$'
            }
            Should -Invoke Get-SantaPrivateVmDeploymentTarget -Times 2
            Should -Invoke Invoke-PrivateAzure -Times 2 -ParameterFilter { $Arguments[1] -eq 'auto-shutdown' }
            Should -Invoke Get-SantaHttpsEndpointFacts -Times 0
            Should -Invoke Send-PrivateInstallCommand -Times 0
            Should -Invoke Complete-SantaBackendInstallation -Times 0
        }
        It 'builds deterministic source bundles with bounded chunks and verifies every source hash' {
            $one = New-PrivateSourceBundle; $two = New-PrivateSourceBundle
            $one.Sha256 | Should -BeExactly $two.Sha256
            foreach ($chunk in $one.Chunks) { $chunk.Length | Should -BeLessOrEqual 24576 }
            $compressed = [Convert]::FromBase64String(($one.Chunks -join ''))
            [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($compressed)) | Should -Be $one.ArchiveSha256
            $memory = [IO.MemoryStream]::new($compressed); $zip = [IO.Compression.GZipStream]::new($memory, [IO.Compression.CompressionMode]::Decompress)
            $raw = [IO.MemoryStream]::new()
            try { $zip.CopyTo($raw); $bytes = $raw.ToArray() } finally { $zip.Dispose(); $memory.Dispose(); $raw.Dispose() }
            [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($bytes)) | Should -Be $one.Sha256
            $package = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json -AsHashtable
            $package.files.Count | Should -Be $files.Count
            foreach ($entry in $package.files.Values) {
                [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData([Convert]::FromBase64String($entry.base64))) | Should -Be $entry.sha256
            }
        }
        It 'observes an unknown submit instead of repeating initialization and finalizes machine outputs' {
            Mock Invoke-PrivateAzure { @{} }
            Mock New-PrivateSourceBundle { [pscustomobject]@{ Sha256 = 'a' * 64; ArchiveSha256 = 'b' * 64; Chunks = @('AAAA', 'BBBB') } }
            $script:observations = 0
            Mock Send-PrivateInstallCommand { param($Target, $Command)
                switch ($Command.mode) {
                    chunk { return @{ scope = 'private-azd-install-chunk'; index = $Command.index; count = $Command.count } }
                    submit { throw 'Synthetic submission timeout.' }
                    observe {
                        $script:observations++
                        if ($script:observations -eq 1) { return @{ scope = 'private-azd-install-observation'; state = 'not-installed'; completion = $null } }
                        return @{ scope = 'private-azd-install-observation'; unit = 'azd-santa-install-aaaaaaaaaaaaaaaa.service'; state = 'active'; completion = @{
                            scope = 'private-azd-install-complete'; bundle_sha256 = 'a' * 64
                            outputs = @{ } + $script:target + @{ ImageId = 'sha256:' + ('c' * 64); ComposePath = '/bound/compose.json'; ComposeSha256 = 'd' * 64; Origin = 'https://localhost:8000' } } }
                    }
                }
            }
            Invoke-PrivateVmAzdHook postprovision
            Should -Invoke Send-PrivateInstallCommand -Times 1 -Exactly -ParameterFilter { $Command.mode -eq 'submit' }
            Should -Invoke Send-PrivateInstallCommand -Times 2 -Exactly -ParameterFilter { $Command.mode -eq 'observe' }
            Should -Invoke Complete-SantaBackendInstallation -Times 1
            Should -Invoke Invoke-PrivateAzd -Times 1 -ParameterFilter { $Arguments[1] -eq 'set' -and $Arguments[2] -eq 'SANTA_OPERATOR_BINDING_PATH' }
        }
        It 'rejects incomplete Entra opt-in before provisioning' {
            $values.SANTA_PRIVATE_ENTRA = 'true'
            { Invoke-PrivateVmAzdHook preprovision } | Should -Throw '*SANTA_PRIVATE_HTTPS_ORIGIN*'
            $values.SANTA_PRIVATE_HTTPS_ORIGIN = 'true'
            Mock Invoke-PrivateEntraSeal { throw 'Private input unavailable' }
            { Invoke-PrivateVmAzdHook preprovision } | Should -Throw '*Private input unavailable*'
            Should -Invoke Invoke-PrivateAzure -Times 0
        }
        It 'binds selected HTTPS facts with Entra <Enabled> and replacement <Replacement>' -ForEach @(
            @{Enabled='false'; Replacement='none'}, @{Enabled='true'; Replacement='none'},
            @{Enabled='true'; Replacement='recipient'}, @{Enabled='true'; Replacement='delivery'}
        ) {
            $script:values.SANTA_PRIVATE_ENTRA = $Enabled
            $script:replacement = $Replacement
            if ($Replacement -eq 'delivery') {
                Mock Get-SantaPrivateVmDeploymentTarget {
                    $changed = $script:target.Clone()
                    $changed.VmInstanceId = '44444444-4444-4444-8444-444444444444'
                    $changed
                } -ParameterFilter { $ExpectedTenantId -ceq $script:target.TenantId }
            }
            Mock Invoke-PrivateEntraSeal {
                param($EnvironmentName,$PublicArguments)
                if ($PublicArguments.Count -ne 4 -or $PublicArguments[3] -cne $script:origin) { throw 'Invalid public context' }
                @{mode='install-entra'; kid_sha256='c'*64; ciphertext_base64='opaque'}
            }
            $script:values.SANTA_PRIVATE_HTTPS_ORIGIN = 'true'
            $script:origin = 'https://santa-1111111111114111-synthetic-vm.westus2.cloudapp.azure.com'
            Mock Get-SantaHttpsEndpointFacts { @{ Fqdn = $script:origin.Substring(8); VmInstanceId = $script:target.VmInstanceId } }
            Mock Invoke-PrivateAzure { @{} }
            Mock New-PrivateSourceBundle { [pscustomobject]@{ Sha256 = 'a'*64; ArchiveSha256 = 'b'*64; Chunks = @('AAAA') } }
            $script:submitted = $false
            Mock Send-PrivateInstallCommand { param($Target,$Command)
                if ($Command.mode -eq 'recipient') {
                    $Command.target.VmInstanceId | Should -BeExactly $script:target.VmInstanceId
                    $Command.https_origin | Should -BeExactly $script:origin
                    $Command.archive_sha256 | Should -BeExactly ('b'*64)
                    $Command.count | Should -Be 1
                    $instance = if ($script:replacement -eq 'recipient') { 'replacement' } else { $script:target.VmInstanceId }
                    return @{scope='private-entra-recipient'; public_key='A'*564; vm_instance_id=$instance}
                }
                if ($Command.mode -eq 'observe') {
                    if ($script:values.SANTA_PRIVATE_ENTRA -ceq 'true') {
                        $Command.entra_enabled | Should -BeTrue
                        $Command.target.VmInstanceId | Should -BeExactly $script:target.VmInstanceId
                        $Command.https_origin | Should -BeExactly $script:origin
                        $Command.https_endpoint.Fqdn | Should -BeExactly $script:origin.Substring(8)
                    } else { $Command.ContainsKey('entra_enabled') | Should -BeFalse }
                    if (-not $script:submitted) { return @{scope='private-azd-install-observation'; state='not-installed'; completion=$null} }
                    $Command.recipient_sha256 | Should -BeExactly ('c'*64)
                    return @{scope='private-azd-install-observation'; unit='azd-santa-install-aaaaaaaaaaaaaaaa.service'; completion=@{
                        scope='private-azd-install-complete'; bundle_sha256='a'*64; outputs=@{}+$script:target+@{Origin=$script:origin} } }
                }
                if ($Command.mode -eq 'chunk') { return @{ scope='private-azd-install-chunk'; index=0; count=1 } }
                if ($script:values.SANTA_PRIVATE_ENTRA -eq 'true') {
                    $Command.entra_enabled | Should -BeTrue
                    $Command.entra_envelope.ciphertext_base64 | Should -BeExactly 'opaque'
                    $script:submitted = $true
                    throw 'Synthetic lost submit response'
                } else { $Command.ContainsKey('entra_envelope') | Should -BeFalse }
                $Command.https_origin | Should -BeExactly $script:origin
                $Command.https_endpoint.Fqdn | Should -BeExactly $script:origin.Substring(8)
                $Command.https_endpoint.VmInstanceId | Should -BeExactly $script:target.VmInstanceId
                @{ scope='private-azd-install-observation'; unit='azd-santa-install-aaaaaaaaaaaaaaaa.service'; completion=@{
                    scope='private-azd-install-complete'; bundle_sha256='a'*64; outputs=@{}+$script:target+@{Origin=$script:origin} } }
            }
            if ($Replacement -ne 'none') {
                $message = if ($Replacement -eq 'recipient') { '*Guest Entra recipient unavailable*' } else { '*provisioned VM outputs missing/mismatched*' }
                { Invoke-PrivateVmAzdHook postprovision } | Should -Throw $message
                Should -Invoke Invoke-PrivateEntraSeal -Exactly -Times ([int]($Replacement -eq 'delivery'))
                Should -Invoke Send-PrivateInstallCommand -Times 0 -ParameterFilter { $Command.mode -eq 'submit' }
                return
            }
            Invoke-PrivateVmAzdHook postprovision
            Should -Invoke Send-PrivateInstallCommand -Times 1 -Exactly -ParameterFilter { $Command.mode -eq 'submit' }
            Should -Invoke Send-PrivateInstallCommand -Times ([int]($Enabled -eq 'true')) -Exactly -ParameterFilter { $Command.mode -eq 'recipient' }
            Should -Invoke Invoke-PrivateEntraSeal -Exactly -Times ([int]($Enabled -eq 'true'))
            Should -Invoke Get-SantaHttpsEndpointFacts -Times 1 -Exactly -ParameterFilter {
                $TenantId -eq $script:target.TenantId -and $SubscriptionId -eq $script:target.SubscriptionId -and
                $VmInstanceId -eq $script:target.VmInstanceId -and $EnvironmentName -eq 'synthetic'
            }
            Should -Invoke Complete-SantaBackendInstallation -Times 1 -Exactly -ParameterFilter { $InstallationOutputs.Origin -ceq $script:origin }
        }
        It 'requires the installed instance and origin before a restricted window' {
            $script:values.SANTA_PRIVATE_HTTPS_ORIGIN = 'true'
            Mock Get-SantaHttpsEndpointFacts { @{ Fqdn = 'pilot.westus2.cloudapp.azure.com' } }
            Mock Test-PrivateVmSavedEvidence { $false }
            { Invoke-PrivateVmRestrictedHttpsWindow synthetic '1.1.1.1/32' -WhatIf } | Should -Throw '*operator binding*'
            Should -Invoke Test-PrivateVmSavedEvidence -Times 1 -Exactly -ParameterFilter {
                $ExpectedOrigin -ceq 'https://pilot.westus2.cloudapp.azure.com' -and $Target.VmInstanceId -eq $script:target.VmInstanceId
            }
        }
        It 'rechecks the approved Entra origin and VM before each guided HTTPS action' {
            $script:values.SANTA_PRIVATE_HTTPS_ORIGIN = 'true'
            $script:values.SANTA_PRIVATE_ENTRA = 'true'
            Mock Get-SantaHttpsEndpointFacts { @{ Fqdn = 'changed.example' } }
            Mock Assert-PrivateStatusBinding {}
            $approved = @{ Origin = 'https://approved.example' }
            { Get-PrivateVmHeldHttpsReadiness synthetic -ApprovedBinding $approved } | Should -Throw '*approved origin*'
            { Invoke-PrivateVmHeldCertificateTrial synthetic -ApprovedBinding $approved -WhatIf } | Should -Throw '*approved origin*'
            { Invoke-PrivateVmRestrictedHttpsWindow synthetic '1.1.1.1/32' -ApprovedBinding $approved -WhatIf } | Should -Throw '*approved origin*'
            Should -Invoke Assert-PrivateStatusBinding -Times 3 -Exactly
        }
        It 'blocks any new window while the previous attempt remains unresolved' {
            $first = Join-Path $script:privateDirectory 'certificate-1'
            $pending = Start-PrivateHttpsAttempt $first
            try {
                { Start-PrivateHttpsAttempt (Join-Path $script:privateDirectory 'restricted-2') } | Should -Throw '*reconcile*'
                [IO.File]::ReadAllText($pending) | Should -BeExactly $first
                $null = [IO.Directory]::CreateDirectory($first)
                $stop = Join-Path $first 'guest-stop.json'
                $outcome = Join-Path $first 'ingress-outcome.json'
                '{"action":"stop","vm_instance_id":"same"}' | Set-Content $stop
                '{"original_observed":true,"verified_closed":false}' | Set-Content $outcome
                { Complete-PrivateHttpsAttempt $pending $first 'same' } | Should -Throw '*Reconcile*'
                '{"original_observed":true,"verified_closed":true}' | Set-Content $outcome
                { Complete-PrivateHttpsAttempt $pending $first 'other' } | Should -Throw '*Reconcile*'
                Complete-PrivateHttpsAttempt $pending $first 'same'
                Test-Path $pending | Should -BeFalse
            } finally { [IO.File]::Delete($pending) }
        }
        It 'checks a late certificate only after verified closure on the same VM' {
            Mock Get-PrivateHeldHttpsSelection { @{Facts=@{Fqdn='lab.example'};Target=@{VmInstanceId='same'}} }
            Mock Get-PrivateVmHeldHttpsReadiness {
                Test-Path (Join-Path $script:privateDirectory 'https-window.pending') | Should -BeFalse
                @{VmInstanceId='same';Fingerprint='a'*64}
            } -ParameterFilter { $CertificateStatus }
            $old = $script:server
            try {
                $script:server = $script:privateDirectory
                @'
import pathlib, sys
folder = pathlib.Path(sys.argv[1])
(folder / 'guest-stop.json').write_text('{"action":"stop","vm_instance_id":"same"}')
(folder / 'ingress-outcome.json').write_text('{"original_observed":true,"verified_closed":true}')
print('{"probe_timeout":true}')
'@ | Set-Content (Join-Path $script:server 'run_held_certificate_trial.py')
                $result = Invoke-PrivateVmHeldCertificateTrial synthetic -Confirm:$false
                $result.Certificate.Fingerprint | Should -BeExactly ('a'*64)
                Should -Invoke Get-PrivateVmHeldHttpsReadiness -Exactly -Times 1
            } finally { $script:server = $old }
        }
        It 'validates the staged guest proof through the selected azd environment' {
            $script:values.SANTA_PRIVATE_HTTPS_ORIGIN = 'true'
            $root = '/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/rg-azd-santa-vm-synthetic/providers'
            $script:target.VmId = $script:values.SANTA_VM_RESOURCE_ID = "$root/Microsoft.Compute/virtualMachines/vm-santa-lab"
            $nic = "$root/Microsoft.Network/networkInterfaces/nic-santa-lab"
            $script:facts = @{ scope='azd-santa-selected-arm-endpoint-v1'; TenantId=$script:target.TenantId
                SubscriptionId=$script:target.SubscriptionId; EnvironmentName='synthetic'; VmId=$script:target.VmId
                VmInstanceId=$script:target.VmInstanceId; NicId=$nic; IpConfigurationId="$nic/ipConfigurations/primary"
                PublicIpId="$root/Microsoft.Network/publicIPAddresses/pip-santa-lab-egress"; PublicIpAddress='8.8.8.8'
                Fqdn='santa-1111111111114111-synthetic-vm.westus2.cloudapp.azure.com' }
            Mock Get-SantaHttpsEndpointFacts { $script:facts }
            $script:leaf = @{}
            Mock Invoke-PrivateAzure {
                $Arguments[0..2] -join ' ' | Should -BeExactly 'vm run-command invoke'
                $Arguments[4] | Should -BeExactly $script:target.SubscriptionId
                $Arguments[6] | Should -BeExactly $script:target.ResourceGroup
                $request = Get-Content -LiteralPath ($Arguments[-1].Substring(1)) -Raw
                $nonce = [regex]::Match($request, 'SANTA_HELD_READBACK_DONE:[a-f0-9]{32}').Value
                $proof = ($script:leaf + @{ scope='santa-held-https-readiness-v1'; vm_instance_id=$script:target.VmInstanceId; fqdn=$script:facts.Fqdn
                    tcp443='unbound'; held_unit='disabled'; binary_sha256='b'*64; acme_empty=($script:leaf.Count -eq 0) }) | ConvertTo-Json -Compress
                @{ value=@(@{ code='ComponentStatus/StdOut/succeeded'; message="SANTA_HELD_READY:$proof`n$nonce" }) }
            }
            (Get-PrivateVmHeldHttpsReadiness -EnvironmentName synthetic).acme_empty | Should -BeTrue
            { Get-PrivateVmHeldHttpsReadiness synthetic -CertificateStatus } | Should -Throw '*No issued*'
            $script:leaf = @{can_issue=$true}
            (Get-PrivateVmHeldHttpsReadiness synthetic -CertificateStatus -AllowUnissued).CanIssue | Should -BeTrue
            { Get-PrivateVmHeldHttpsReadiness synthetic -CertificateStatus } | Should -Throw '*No issued*'
            $script:leaf = @{ certificate_sha256='a'*64; certificate_expires_utc='2099-06-01T00:00:00+00:00'
                renew_after_utc='2099-05-01T00:00:00.000000+00:00' }
            (Get-PrivateVmHeldHttpsReadiness synthetic -CertificateStatus).RenewalDue | Should -BeFalse
            $script:leaf.renew_after_utc = '2020-01-01T00:00:00.000000+00:00'
            (Get-PrivateVmHeldHttpsReadiness synthetic -CertificateStatus).RenewalDue | Should -BeTrue
            $script:leaf.renew_after_utc = '2099-05-01T00:00:00'
            { Get-PrivateVmHeldHttpsReadiness synthetic -CertificateStatus } | Should -Throw '*certificate evidence*'
            Should -Invoke Invoke-PrivateAzure -Times 7 -Exactly
        }
        It 'rejects invalid <flag> input <label> in either phase before writes or target selection' -ForEach @(
            @{ Flag = 'SANTA_PRIVATE_BACKEND_INSTALL'; Value = 'True'; Label = 'uppercase' },
            @{ Flag = 'SANTA_PRIVATE_BACKEND_INSTALL'; Value = $true; Label = 'boolean' },
            @{ Flag = 'SANTA_PRIVATE_HTTPS_ORIGIN'; Value = 'https://example.invalid'; Label = 'URL' },
            @{ Flag = 'SANTA_PRIVATE_HTTPS_ORIGIN'; Value = $true; Label = 'boolean' }
        ) {
            $script:values[$Flag] = $Value
            Mock New-ProvisioningPublicKey { 'ssh-rsa AAAA azd-private-provisioning-only' }
            foreach ($phase in @('preprovision', 'postprovision')) {
                { Invoke-PrivateVmAzdHook $phase } | Should -Throw "*$Flag must be true or false*"
            }
            Should -Invoke New-ProvisioningPublicKey -Times 0 -Exactly
            @(Get-ChildItem -LiteralPath $script:privateDirectory -Force).Count | Should -Be 0
            Should -Invoke Invoke-PrivateAzd -Times 0 -Exactly -ParameterFilter { $Arguments[1] -eq 'set' }
            Should -Invoke Get-SantaPrivateVmDeploymentTarget -Times 0 -Exactly
            Should -Invoke Invoke-PrivateAzure -Times 0 -Exactly
            Should -Invoke Get-SantaHttpsEndpointFacts -Times 0 -Exactly
        }
        It 'rejects fresh HTTPS without backend opt-in even when a public key override already exists' {
            $script:values.Remove('SANTA_PRIVATE_BACKEND_INSTALL')
            $script:values.SANTA_PRIVATE_HTTPS_ORIGIN = 'true'
            $script:values.SANTA_VM_SSH_PUBLIC_KEY = 'user-supplied-public-key'
            foreach ($phase in @('preprovision', 'postprovision')) {
                { Invoke-PrivateVmAzdHook $phase } | Should -Throw '*requires SANTA_PRIVATE_BACKEND_INSTALL=true*'
            }
            @(Get-ChildItem -LiteralPath $script:privateDirectory -Force).Count | Should -Be 0
            Should -Invoke Invoke-PrivateAzd -Times 0 -Exactly -ParameterFilter { $Arguments[1] -eq 'set' }
            Should -Invoke Get-SantaPrivateVmDeploymentTarget -Times 0 -Exactly
            Should -Invoke Invoke-PrivateAzure -Times 0 -Exactly
            Should -Invoke Get-SantaHttpsEndpointFacts -Times 0 -Exactly
        }
        It 'schedules shutdown on the selected VM before a failed HTTPS discovery' {
            $script:values.SANTA_PRIVATE_HTTPS_ORIGIN = 'true'
            $script:shutdownScheduled = $false
            Mock Invoke-PrivateAzure {
                $Arguments[0..8] -join ' ' | Should -BeExactly "vm auto-shutdown --subscription $($script:target.SubscriptionId) --resource-group $($script:target.ResourceGroup) --name $($script:target.VmName) --time"
                $script:shutdownScheduled = $true
                @{ status = 'Enabled' }
            }
            Mock Get-SantaHttpsEndpointFacts {
                $script:shutdownScheduled | Should -BeTrue
                throw 'Synthetic HTTPS discovery failure.'
            }
            Mock New-PrivateSourceBundle { throw 'Unexpected bundle creation.' }
            { Invoke-PrivateVmAzdHook postprovision } | Should -Throw '*Synthetic HTTPS discovery failure*'
            Should -Invoke Invoke-PrivateAzure -Times 1 -Exactly
            Should -Invoke Get-SantaHttpsEndpointFacts -Times 1 -Exactly -ParameterFilter { $WaitForProvisioning }
            Should -Invoke New-PrivateSourceBundle -Times 0 -Exactly
            Should -Invoke Complete-SantaBackendInstallation -Times 0 -Exactly
        }
        It 'stops before HTTPS discovery and installation when shutdown scheduling fails' {
            $script:values.SANTA_PRIVATE_HTTPS_ORIGIN = 'true'
            Mock Invoke-PrivateAzure { throw 'Synthetic shutdown scheduling failure.' }
            Mock New-PrivateSourceBundle { throw 'Unexpected bundle creation.' }
            { Invoke-PrivateVmAzdHook postprovision } | Should -Throw '*Synthetic shutdown scheduling failure*'
            Should -Invoke Invoke-PrivateAzure -Times 1 -Exactly -ParameterFilter { $Arguments[1] -eq 'auto-shutdown' }
            Should -Invoke Get-SantaHttpsEndpointFacts -Times 0 -Exactly
            Should -Invoke New-PrivateSourceBundle -Times 0 -Exactly
            Should -Invoke Complete-SantaBackendInstallation -Times 0 -Exactly
        }
        It 'rejects a stale VM instance output before shutdown or HTTPS discovery' {
            $script:values.SANTA_PRIVATE_HTTPS_ORIGIN = 'true'
            $script:values.SANTA_VM_INSTANCE_ID = '44444444-4444-4444-8444-444444444444'
            { Invoke-PrivateVmAzdHook postprovision } | Should -Throw '*provisioned VM outputs missing/mismatched*'
            Should -Invoke Invoke-PrivateAzure -Times 0 -Exactly
            Should -Invoke Get-SantaHttpsEndpointFacts -Times 0 -Exactly
            Should -Invoke Complete-SantaBackendInstallation -Times 0 -Exactly
        }
        It 'keeps maximum chunk commands below the packet bound and requires their exact receipt' {
            Mock Invoke-PrivateAzure { param($Arguments)
                $script = [IO.File]::ReadAllText($Arguments[-1].Substring(1))
                [Text.Encoding]::UTF8.GetByteCount($script) | Should -BeLessOrEqual 65536
                $requestMatch = [regex]::Match($script, "(?m)^export AZD_PRIVATE_INSTALL_COMMAND='(?<data>[A-Za-z0-9+/=]+)'$")
                $command = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($requestMatch.Groups['data'].Value)) | ConvertFrom-Json
                $command.data.Length | Should -Be 24576
                $nonce = [regex]::Match($script, "SANTA_PRIVATE_TRANSPORT_DONE:(?<nonce>[a-f0-9]{32})").Groups['nonce'].Value
                $payload = @{ scope = 'private-azd-install-chunk'; bundle_sha256 = $command.bundle_sha256; index = 0; count = 1 } | ConvertTo-Json -Compress
                @{ value = @(@{ code = 'ProvisioningState/succeeded'; level = 'Info'; message = "SANTA_PRIVATE_INSTALL_JSON:$payload`nSANTA_PRIVATE_TRANSPORT_DONE:$nonce" }) }
            }
            $result = Send-PrivateInstallCommand $script:target @{ mode = 'chunk'; bundle_sha256 = 'a' * 64; archive_sha256 = 'b' * 64; index = 0; count = 1; data = 'A' * 24576 }
            $result.index | Should -Be 0
            Mock Invoke-PrivateAzure { @{ value = @(@{ code = 'ProvisioningState/succeeded'; message = 'No receipt was staged.' }) } }
            { Send-PrivateInstallCommand $script:target @{ mode = 'observe'; bundle_sha256 = 'a' * 64 } } | Should -Throw '*receipt absent*'
        }
        It 'reads an existing completed install without uploading or submitting another initialization' {
            Mock Invoke-PrivateAzure { @{} }
            Mock New-PrivateSourceBundle { [pscustomobject]@{ Sha256 = 'a' * 64; ArchiveSha256 = 'b' * 64; Chunks = @('AAAA') } }
            Mock Send-PrivateInstallCommand {
                @{ scope = 'private-azd-install-observation'; unit = 'azd-santa-install-aaaaaaaaaaaaaaaa.service'; state = 'active'; completion = @{
                    scope = 'private-azd-install-complete'; bundle_sha256 = 'a' * 64
                    outputs = @{ } + $script:target + @{ ImageId = 'sha256:' + ('c' * 64); ComposePath = '/bound/compose.json'; ComposeSha256 = 'd' * 64; Origin = 'https://localhost:8000' } } }
            }
            Invoke-PrivateVmAzdHook postprovision
            Should -Invoke Send-PrivateInstallCommand -Times 0 -ParameterFilter { $Command.mode -in @('chunk', 'submit') }
            Should -Invoke Complete-SantaBackendInstallation -Times 1
        }
        It 'rejects a missing, malformed or differently scoped deployment before any write' -ForEach @(
            @{ Id = '' }, @{ Id = '/selected/deployment' },
            @{ Id = @('/subscriptions/11111111-1111-4111-8111-111111111111/providers/Microsoft.Resources/deployments/private-test') },
            @{ Id = '/subscriptions/99999999-9999-4999-8999-999999999999/providers/Microsoft.Resources/deployments/private-test' },
            @{ Id = '/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/other/providers/Microsoft.Resources/deployments/private-test' }
        ) {
            $script:values.SANTA_VM_DEPLOYMENT_ID = $Id
            $script:values.SANTA_PRIVATE_HTTPS_ORIGIN = 'true'
            Mock Send-PrivateInstallCommand { throw 'Unexpected delivery.' }
            { Invoke-PrivateVmAzdHook postprovision } | Should -Throw '*canonical deployment*'
            Should -Invoke Invoke-PrivateAzure -Times 0
            Should -Invoke Get-SantaHttpsEndpointFacts -Times 0
            Should -Invoke Send-PrivateInstallCommand -Times 0
            Should -Invoke Complete-SantaBackendInstallation -Times 0
            Should -Invoke Invoke-PrivateAzd -Times 0 -ParameterFilter { $Arguments[0] -eq 'env' -and $Arguments[1] -eq 'set' }
        }
        It 'fails actionable on a failed retained job without resetting data or operators' {
            Mock Invoke-PrivateAzure { @{} }
            Mock New-PrivateSourceBundle { [pscustomobject]@{ Sha256 = 'a' * 64; ArchiveSha256 = 'b' * 64; Chunks = @('AAAA') } }
            Mock Send-PrivateInstallCommand { @{ scope = 'private-azd-install-observation'; state = 'failed'; completion = $null } }
            { Invoke-PrivateVmAzdHook postprovision } | Should -Throw '*same unit/data retained*'
            Should -Invoke Send-PrivateInstallCommand -Times 0 -ParameterFilter { $Command.mode -in @('chunk', 'submit') }
            Should -Invoke Complete-SantaBackendInstallation -Times 0
        }
        It 'runs relay and fresh-only guard tests without external operations' {
            $root = Split-Path (Split-Path (Get-Module PrivateVmInstall).Path -Parent) -Parent
            $root = Split-Path $root -Parent
            $result = & python -m unittest discover -s (Join-Path $root 'tests') -p test_private_install.py 2>&1
            $LASTEXITCODE | Should -Be 0 -Because ($result -join "`n")
        }
        It 'reports only the allowlisted failure for the bound failed job' -ForEach @(
            @{ Code = 'source-verification'; Bundle = 'a' * 64; Message = '*SantaInstall.source-verification*' },
            @{ Code = 'private-canary'; Bundle = 'a' * 64; Message = '*same unit/data retained*' },
            @{ Code = 'source-verification'; Bundle = 'b' * 64; Message = '*same unit/data retained*' }
        ) {
            $script:failure = @{ scope = 'private-azd-install-observation'; bundle_sha256 = $Bundle
                unit = 'azd-santa-install-aaaaaaaaaaaaaaaa.service'; state = 'failed'; completion = $null; failure_code = $Code }
            Mock Invoke-PrivateAzure { @{} }
            Mock New-PrivateSourceBundle { [pscustomobject]@{ Sha256 = 'a' * 64; ArchiveSha256 = 'b' * 64; Chunks = @('AAAA') } }
            Mock Send-PrivateInstallCommand { $script:failure }
            $output = & {
                try { Invoke-PrivateVmAzdHook postprovision } catch { $_.Exception.Message }
            } *>&1 | Out-String
            $output | Should -BeLike $Message
            $output | Should -Not -Match 'private-canary'
            Should -Invoke Send-PrivateInstallCommand -Times 1 -Exactly -ParameterFilter { $Command.mode -eq 'observe' }
            Should -Invoke Send-PrivateInstallCommand -Times 0 -Exactly -ParameterFilter { $Command.mode -in @('chunk','submit') }
            Should -Invoke Complete-SantaBackendInstallation -Times 0 -Exactly
        }
    }
}
