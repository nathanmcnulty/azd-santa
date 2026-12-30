#Requires -Version 7.6
# Original Unlicense. Optional private template lifecycle; no root Intune hooks.
Set-StrictMode -Version Latest
$server = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../server'))
Import-Module (Join-Path $server 'SetupTransport.psm1') -Force
Import-Module (Join-Path $server 'SealedSetup.psm1') -Force
Import-Module (Join-Path $server 'HttpsEndpoint.psm1') -Force
$files = @('private_install.py', 'private_install_transport.py', 'bootstrap-host.sh', 'prepare_source.py',
    'prepare_core_build.py', 'prepare_operator_mfa.py', 'operator_mfa.py', 'prepare_operator_recovery.py',
    'operator_recovery.py', 'sealed_setup.py', 'prepare_request_limits.py', 'santa_request_limits.py',
    'prepare_database_roles.py', 'database_roles.py', 'prepare_zentral_eval.py', 'stage_runtime.py',
    'runtime_service.py', 'entra_runtime.py', 'santa_admission.py', 'cold_backup.py', 'native_snapshot.py',
    'worker_lifecycle.py', 'prepare_worker_lifecycle.py', 'test_live_zentral.py',
    'zentral-source.lock.json', 'dependency-images.lock.json', 'prepare_held_https.py',
    'https_edge.py', 'prepare_https_proxy.py', 'caddy.lock.json')

function ConvertFrom-PrivateVmStatusJson([string]$Text) {
    # Validate the raw response before PowerShell can collapse duplicate keys.
    $options = [Text.Json.JsonDocumentOptions]::new()
    $options.MaxDepth = 48
    $options.AllowDuplicateProperties = $false
    [Text.Json.JsonDocument]::Parse($Text, $options).Dispose()
    $value = ConvertFrom-Json -InputObject $Text -AsHashtable -NoEnumerate -DateKind String -Depth 48 -ErrorAction Stop
    return ,$value
}

function Invoke-PrivateAzd {
    param([string[]]$Arguments, [switch]$Json, [switch]$SingleDocument)
    $value = & azd --cwd $PSScriptRoot @Arguments 2>$null
    if ($LASTEXITCODE) { throw 'Selected azd environment operation failed.' }
    if ($Json) {
        try {
            $text = $value -join "`n"
            if ($SingleDocument) { return ,(ConvertFrom-PrivateVmStatusJson $text) }
            $text | ConvertFrom-Json -AsHashtable
        } catch { throw 'Selected azd response was not complete JSON.' }
    }
}

function Invoke-PrivateAzure {
    param([string[]]$Arguments, [switch]$SingleDocument)
    $value = & az @Arguments --only-show-errors -o json 2>$null
    if ($LASTEXITCODE) { throw 'Selected Azure operation did not return a confirmed result.' }
    try {
        $text = $value -join "`n"
        if ($SingleDocument) { return ,(ConvertFrom-PrivateVmStatusJson $text) }
        $text | ConvertFrom-Json -AsHashtable
    } catch { throw 'Selected Azure response was not complete JSON; inspect same operation.' }
}

function New-ProvisioningPublicKey {
    $key = [Security.Cryptography.RSA]::Create(3072)
    try {
        $parameters = $key.ExportParameters($false)
        $buffer = [Collections.Generic.List[byte]]::new()
        foreach ($item in @([Text.Encoding]::ASCII.GetBytes('ssh-rsa'), $parameters.Exponent, $parameters.Modulus)) {
            [byte[]]$bytes = $item
            if ($bytes[0] -band 128) { $bytes = [byte[]](@(0) + $bytes) }
            $size = [BitConverter]::GetBytes([uint32]$bytes.Length)
            if ([BitConverter]::IsLittleEndian) { [Array]::Reverse($size) }
            $buffer.AddRange($size); $buffer.AddRange($bytes)
        }
        'ssh-rsa ' + [Convert]::ToBase64String($buffer.ToArray()) + ' azd-private-provisioning-only'
    } finally { $key.Dispose() } # Throwaway key: private material is never exported.
}

function Get-PrivateEnvironmentDirectory([string]$Name) {
    Join-Path $PSScriptRoot ".azure/$Name"
}

function Assert-PrivateProvisionedVmOutputs {
    param([hashtable]$Values, [hashtable]$Target)
    foreach ($pair in @(@('AZURE_SUBSCRIPTION_ID', 'SubscriptionId'), @('AZURE_RESOURCE_GROUP', 'ResourceGroup'),
            @('SANTA_VM_NAME', 'VmName'), @('SANTA_VM_RESOURCE_ID', 'VmId'), @('SANTA_VM_INSTANCE_ID', 'VmInstanceId'))) {
        if ($Values[$pair[0]] -isnot [string] -or $Values[$pair[0]] -ine $Target[$pair[1]]) {
            throw 'Authoritative provisioned VM outputs missing/mismatched.'
        }
    }
}

function Assert-PrivateStatusVmOutputs([hashtable]$Values, [hashtable]$Target) {
    foreach ($pair in @(@('AZURE_SUBSCRIPTION_ID', 'SubscriptionId'), @('AZURE_RESOURCE_GROUP', 'ResourceGroup'),
            @('SANTA_VM_NAME', 'VmName'), @('SANTA_VM_RESOURCE_ID', 'VmId'), @('SANTA_VM_INSTANCE_ID', 'VmInstanceId'))) {
        if (-not (Test-SantaStatusAzureId $Values[$pair[0]] $Target[$pair[1]])) {
            throw 'Authoritative status outputs missing or mismatched.'
        }
    }
}

function Read-PrivateVmStatusFile([string]$Path, [int]$Limit) {
    $file = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($file -isnot [IO.FileInfo] -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Expected a regular local evidence file.'
    }
    $stream = [IO.File]::Open($Path, 'Open', 'Read', 'Read')
    try {
        if ($stream.Length -lt 1 -or $stream.Length -gt $Limit) { throw 'Invalid local evidence size.' }
        $bytes = [byte[]]::new([int]$stream.Length)
        $stream.ReadExactly($bytes)
        [Text.UTF8Encoding]::new($false, $true).GetString($bytes)
    } finally { $stream.Dispose() }
}

function Assert-PrivateStatusBinding($Binding, [hashtable]$Target) {
    Assert-SantaStatusKeys $Binding (@($Target.Keys) + @('ImageId', 'ComposePath', 'ComposeSha256', 'Origin')) -Exact
    foreach ($key in @('TenantId', 'SubscriptionId', 'ResourceGroup', 'VmName', 'VmId', 'VmInstanceId')) {
        if (-not (Test-SantaStatusAzureId $Binding[$key] $Target[$key])) { throw 'Saved VM identity mismatch.' }
    }
    if ($Binding['EnvironmentName'] -isnot [string] -or
        -not [string]::Equals($Binding['EnvironmentName'], $Target.EnvironmentName, [StringComparison]::Ordinal)) {
        throw 'Saved environment mismatch.'
    }
    foreach ($pair in @(
        @('ImageId', '\Asha256:[a-f0-9]{64}\z'),
        @('ComposePath', '\A/var/lib/azd-santa-qualification/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\.json\z'),
        @('ComposeSha256', '\A[a-f0-9]{64}\z'),
        @('Origin', '\Ahttps://[\x21-\x7e]+\z')
    )) {
        if ($Binding[$pair[0]] -isnot [string] -or $Binding[$pair[0]] -cnotmatch $pair[1]) {
            throw 'Invalid saved runtime field.'
        }
    }
    $originText = $Binding['Origin']
    if ($Binding['ComposePath'].Length -gt 512 -or $originText.Length -gt 256 -or $originText -match '[\\?#@]' -or
        $originText -cnotmatch '\Ahttps://[^/]+/?\z') { throw 'Invalid saved runtime path or origin.' }
    $origin = $null
    if (-not [uri]::TryCreate($originText, [UriKind]::Absolute, [ref]$origin) -or -not $origin.Host) {
        throw 'Invalid saved origin.'
    }
}

function Test-PrivateVmSavedEvidence([hashtable]$Values, [hashtable]$Target, [string]$ExpectedOrigin) {
    try {
        $directory = Get-PrivateEnvironmentDirectory $Target.EnvironmentName
        Assert-SantaStatusKeys $Values @('SANTA_OPERATOR_BINDING_PATH')
        $path = $Values['SANTA_OPERATOR_BINDING_PATH']
        if ($path -isnot [string] -or -not [IO.Path]::IsPathFullyQualified($path) -or
            -not [string]::Equals([IO.Path]::GetFullPath($path), $path, [StringComparison]::Ordinal) -or
            -not [string]::Equals([IO.Path]::GetDirectoryName($path), $directory, [StringComparison]::Ordinal) -or
            [IO.Path]::GetFileName($path) -cnotmatch '\Aoperator-binding-([a-f0-9]{32})\.json\z') { return $false }
        $receiptPath = Join-Path $directory "installation-$($Matches[1]).json"
        # Check the same parent path restrictions as the binding writer.
        Assert-SantaPrivateDestination (Join-Path $directory ('status-path-check-' + [guid]::NewGuid().ToString('N')))
        $binding = ConvertFrom-PrivateVmStatusJson (Read-PrivateVmStatusFile $path 4096)
        Assert-PrivateStatusBinding $binding $Target
        if ($ExpectedOrigin -and $binding.Origin -cne $ExpectedOrigin) { return $false }
        $receipt = ConvertFrom-PrivateVmStatusJson (Read-PrivateVmStatusFile $receiptPath 16384)
        Assert-SantaStatusKeys $receipt @('schemaVersion', 'scope', 'state', 'deploymentId', 'outputs') -Exact
        if ($receipt['schemaVersion'] -isnot [long] -or $receipt['schemaVersion'] -ne 1 -or
            $receipt['scope'] -isnot [string] -or
            -not [string]::Equals($receipt['scope'], 'azd-santa-backend-installation', [StringComparison]::Ordinal) -or
            $receipt['state'] -isnot [string] -or
            -not [string]::Equals($receipt['state'], 'installed', [StringComparison]::Ordinal) -or
            -not (Test-SantaStatusAzureId $receipt['deploymentId'] $Values['SANTA_VM_DEPLOYMENT_ID'])) { return $false }
        $outputs = $receipt['outputs']
        Assert-PrivateStatusBinding $outputs $Target
        foreach ($key in @('ImageId', 'ComposePath', 'ComposeSha256', 'Origin')) {
            if (-not [string]::Equals($binding[$key], $outputs[$key], [StringComparison]::Ordinal)) { return $false }
        }
        return $true
    } catch { return $false }
}

function Get-PrivateVmStatus {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$EnvironmentName)

    $ErrorActionPreference = 'Stop'
    $result = [pscustomobject][ordered]@{
        Check = 'azd-environment'
        PowerState = 'unknown'
        Allocation = 'unknown'
        SavedEvidence = 'unconfirmed'
        NextStep = 'Check the selected nested environment and its ARM deployment in Azure before taking action.'
        Limits = 'Management snapshot and saved local evidence only. Guest and Santa health unverified. Disks and public IPs may still incur charges.'
    }
    try {
        if ($EnvironmentName -cnotmatch '\A[a-z0-9][a-z0-9-]{1,31}\z') { return $result }
        $values = Invoke-PrivateAzd @('env', 'get-values', '--environment', $EnvironmentName, '--output', 'json') -Json -SingleDocument
        Assert-SantaStatusKeys $values @('AZURE_ENV_NAME', 'AZURE_SUBSCRIPTION_ID') -Optional @('AZURE_TENANT_ID')
        $subscription = $values['AZURE_SUBSCRIPTION_ID']
        $tenant = $values['AZURE_TENANT_ID']
        if ($values['AZURE_ENV_NAME'] -isnot [string] -or
            -not [string]::Equals($values['AZURE_ENV_NAME'], $EnvironmentName, [StringComparison]::Ordinal) -or
            -not (Test-SantaStatusGuid $subscription) -or
            ($values.ContainsKey('AZURE_TENANT_ID') -and -not (Test-SantaStatusGuid $tenant))) { return $result }

        $result.Check = 'azd-deployment-outputs'
        $outputKeys = @('AZURE_RESOURCE_GROUP', 'SANTA_VM_NAME', 'SANTA_VM_RESOURCE_ID', 'SANTA_VM_INSTANCE_ID', 'SANTA_VM_DEPLOYMENT_ID')
        Assert-SantaStatusKeys $values $outputKeys
        $group = "rg-azd-santa-vm-$EnvironmentName"
        $deploymentId = $values['SANTA_VM_DEPLOYMENT_ID']
        $deploymentPrefix = "/subscriptions/$($subscription.ToLowerInvariant())"
        if ($deploymentId -isnot [string] -or $deploymentId -cnotmatch '\A[\x21-\x7e]+\z') { return $result }
        $deploymentPattern = "\A$deploymentPrefix/(?:(resourceGroups/$group)/)?providers/Microsoft\.Resources/deployments/([A-Za-z0-9_.()-]{1,64})\z"
        $options = [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant'
        $match = [regex]::Match($deploymentId, $deploymentPattern, $options)
        if (-not $match.Success) { return $result }
        $deploymentName = $match.Groups[2].Value
        if ($deploymentName -cmatch '\A(?:\.{1,2}|-.*)\z') { return $result }
        $scope = if ($match.Groups[1].Success) { @('group', 'show', '--resource-group', $group) } else { @('sub', 'show') }
        $expected = @{
            SubscriptionId = $subscription; ResourceGroup = $group; VmName = 'vm-santa-lab'
            VmId = "$deploymentPrefix/resourceGroups/$group/providers/Microsoft.Compute/virtualMachines/vm-santa-lab"
            VmInstanceId = $values['SANTA_VM_INSTANCE_ID']
        }
        if (-not (Test-SantaStatusGuid $expected.VmInstanceId)) { return $result }
        Assert-PrivateStatusVmOutputs $values $expected

        $result.Check = 'azure-target'
        $readTarget = { param($Arguments) Invoke-PrivateAzure -Arguments $Arguments -SingleDocument }
        $target = Get-SantaPrivateVmDeploymentTarget -SubscriptionId $subscription -EnvironmentName $EnvironmentName `
            -ReadAzure $readTarget -StrictIdentity -ExpectedTenantId $tenant
        Assert-PrivateStatusVmOutputs $values $target

        $result.Check = 'azure-deployment'
        $deployment = Invoke-PrivateAzure (@('deployment') + $scope + @('--subscription', $target.SubscriptionId, '--name', $deploymentName)) -SingleDocument
        Assert-SantaStatusKeys $deployment @('id', 'properties')
        if (-not (Test-SantaStatusAzureId $deployment['id'] $deploymentId)) { return $result }
        $properties = $deployment['properties']
        Assert-SantaStatusKeys $properties @('provisioningState', 'outputs')
        if ($properties['provisioningState'] -isnot [string] -or
            -not [string]::Equals($properties['provisioningState'], 'Succeeded', [StringComparison]::Ordinal)) { return $result }
        $outputs = $properties['outputs']
        # Azure CLI can recase ARM output names. Resolve all five before reading any values.
        if ($outputs -isnot [hashtable]) { return $result }
        $required = [Collections.Generic.HashSet[string]]::new([string[]]$outputKeys, [StringComparer]::OrdinalIgnoreCase)
        $names = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($entry in $outputs.GetEnumerator()) {
            $name = $entry.Key
            $ascii = $name -creplace '[^\x21-\x7e]', ''
            if (-not $required.Contains($ascii)) { continue }
            if ($ascii.Length -ne $name.Length -or -not $names.TryAdd($name, $name)) { return $result }
        }
        if ($names.Count -ne $outputKeys.Count) { return $result }
        foreach ($key in $outputKeys) {
            $output = $outputs[$names[$key]]
            Assert-SantaStatusKeys $output @('value')
            if (-not (Test-SantaStatusAzureId $output['value'] $values[$key])) { return $result }
        }

        $result.Check = 'azure-instance-view'
        $view = Invoke-PrivateAzure @('vm', 'get-instance-view', '--subscription', $target.SubscriptionId,
            '--resource-group', $target.ResourceGroup, '--name', $target.VmName) -SingleDocument
        Assert-SantaStatusKeys $view @('id', 'vmId', 'instanceView')
        if (-not (Test-SantaStatusAzureId $view['id'] $target.VmId) -or
            -not (Test-SantaStatusAzureId $view['vmId'] $target.VmInstanceId)) { return $result }
        if (Test-PrivateVmSavedEvidence $values $target) { $result.SavedEvidence = 'matching-local-receipt-and-binding' }

        $instanceView = $view['instanceView']
        Assert-SantaStatusKeys $instanceView @('statuses')
        $statuses = $instanceView['statuses']
        if ($statuses -isnot [array]) { return $result }
        $power = $null
        foreach ($status in $statuses) {
            Assert-SantaStatusKeys $status @('code')
            $code = $status['code']
            if ($code -isnot [string] -or $code -cnotmatch '\A[\x21-\x7e]+\z') { return $result }
            if ($code.StartsWith('PowerState', [StringComparison]::OrdinalIgnoreCase)) {
                if ($null -ne $power) { return $result }
                $power = $code
            }
        }
        if ([string]::Equals($power, 'PowerState/deallocated', [StringComparison]::Ordinal)) {
            $result.PowerState = 'deallocated'; $result.Allocation = 'deallocated'
        } elseif ([string]::Equals($power, 'PowerState/stopped', [StringComparison]::Ordinal)) {
            $result.PowerState = 'stopped'; $result.Allocation = 'allocated'
        } elseif ([string]::Equals($power, 'PowerState/running', [StringComparison]::Ordinal)) {
            $result.PowerState = 'running'; $result.Allocation = 'allocated'
        } else { return $result }
        $result.Check = 'verified'
        $result.NextStep = 'Use this snapshot to check whether compute is deallocated. Preserve the selected deployment and local evidence for installation follow-up.'
    } catch {
        # The check field names the failed stage without exposing CLI or local data.
    }
    $result
}

function Assert-PrivateOperatorHttps {
    param([uri]$Login)
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $handler.UseCookies = $false
    $client = [Net.Http.HttpClient]::new($handler)
    $client.Timeout = [TimeSpan]::FromSeconds(8)
    try {
        try {
            $response = $client.GetAsync($Login, [Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        } catch {
            throw 'Santa login is unreachable over trusted HTTPS from this workstation. Check VM power and the HTTPS route, then retry. No setup attempt was reserved.'
        }
        try {
            if ($response.StatusCode -ne [Net.HttpStatusCode]::OK) {
                throw "Santa login returned HTTP $([int]$response.StatusCode). Check the HTTPS route, then retry. No setup attempt was reserved."
            }
        } finally { $response.Dispose() }
    } finally { $client.Dispose() }
}

$script:edgePython = if (!$IsWindows -and (Get-Command python3 -CommandType Application -ErrorAction SilentlyContinue)) { 'python3' } else { 'python' }

function Get-PrivateHeldHttpsSelection([string]$EnvironmentName, [switch]$Restricted, $ApprovedBinding, [string]$DeviceSource) {
    $values = Invoke-PrivateAzd @('env', 'get-values', '--environment', $EnvironmentName, '--output', 'json') -Json
    if ($values['AZURE_ENV_NAME'] -cne $EnvironmentName -or $values['SANTA_PRIVATE_BACKEND_INSTALL'] -cne 'true' -or
        $values['SANTA_PRIVATE_HTTPS_ORIGIN'] -cne 'true') { throw 'Select the azd environment with the fresh HTTPS service staged.' }
    $target = Get-SantaPrivateVmDeploymentTarget -SubscriptionId $values['AZURE_SUBSCRIPTION_ID'] -EnvironmentName $EnvironmentName
    Assert-PrivateProvisionedVmOutputs $values $target
    $facts = Get-SantaHttpsEndpointFacts -TenantId $target.TenantId -SubscriptionId $target.SubscriptionId `
        -VmInstanceId $target.VmInstanceId -EnvironmentName $EnvironmentName -DeviceSource $DeviceSource
    if ($null -ne $ApprovedBinding) {
        Assert-PrivateStatusBinding $ApprovedBinding $target
        if ($values['SANTA_PRIVATE_ENTRA'] -cne 'true' -or $ApprovedBinding.Origin -cne "https://$($facts.Fqdn)") {
            throw 'Selected Entra endpoint differs from the approved origin.'
        }
    }
    if (($Restricted -or $null -ne $ApprovedBinding) -and -not (Test-PrivateVmSavedEvidence $values $target ("https://" + $facts.Fqdn))) {
        throw 'The saved installation and operator binding must match the selected instance and HTTPS origin.'
    }
    @{ Target = $target; Facts = $facts }
}

function Get-PrivateVmHeldHttpsReadiness {
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidatePattern('^[a-z0-9-]{2,32}$')][string]$EnvironmentName,
        $ApprovedBinding, [switch]$CertificateStatus, [switch]$AllowUnissued)
    $selection = Get-PrivateHeldHttpsSelection $EnvironmentName -ApprovedBinding $ApprovedBinding
    $target = $selection.Target
    $facts = $selection.Facts

    $renderer = Join-Path $server 'held_https_readiness.py'
    $mode = if ($CertificateStatus) { 'render-status' } else { 'render' }
    $rendered = ($facts | ConvertTo-Json -Compress) | & $script:edgePython -I -B $renderer $mode
    if ($LASTEXITCODE -or -not $rendered) { throw 'Could not render the held HTTPS readiness check.' }
    $marker = 'SANTA_HELD_READY:'
    $nonce = 'SANTA_HELD_READBACK_DONE:' + [guid]::NewGuid().ToString('N')
    $body = ($rendered -join "`n") + "`nprintf '%s\n' '$nonce'`n"
    if ([Text.Encoding]::UTF8.GetByteCount($body) -gt 49152) { throw 'HTTPS readiness check exceeded transport bound.' }
    $path = Join-Path ([IO.Path]::GetTempPath()) ('santa-held-readback-' + [guid]::NewGuid() + '.sh')
    try {
        $file = [IO.FileStream]::new($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $file.Write([Text.Encoding]::UTF8.GetBytes($body)) } finally { $file.Dispose() }
        $result = Invoke-PrivateAzure @('vm', 'run-command', 'invoke', '--subscription', $target.SubscriptionId,
            '--resource-group', $target.ResourceGroup, '--name', $target.VmName, '--command-id', 'RunShellScript', '--scripts', "@$path")
    } finally {
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
    }
    if (-not $result['value'] -or @($result['value'] | Where-Object { $_.code -cnotmatch '/succeeded$' }).Count) {
        throw 'Guest readiness did not reach a successful terminal transport result.'
    }
    $lines = ($result['value'].message -join "`n") -split '\r?\n'
    $proof = @($lines | Where-Object { $_.StartsWith($marker, [StringComparison]::Ordinal) })
    $done = @($lines | Where-Object { $_ -ceq $nonce })
    if ($proof.Count -ne 1 -or $done.Count -ne 1 -or $proof[0].Length -gt 4096 -or
        [array]::IndexOf($lines, $done[0]) -le [array]::IndexOf($lines, $proof[0])) {
        throw 'Guest readiness proof is missing or incomplete. Inspect the selected VM and staged HTTPS files.'
    }
    $receipt = $proof[0].Substring($marker.Length) | ConvertFrom-Json -AsHashtable
    if ($receipt['scope'] -cne 'santa-held-https-readiness-v1' -or $receipt['vm_instance_id'] -cne $target.VmInstanceId -or
        $receipt['fqdn'] -cne $facts.Fqdn -or $receipt['tcp443'] -cne 'unbound' -or $receipt['held_unit'] -cne 'disabled' -or
        $receipt['binary_sha256'] -cnotmatch '^[a-f0-9]{64}$' -or $receipt['acme_empty'] -isnot [bool]) {
        throw 'Guest readiness proof does not match the selected VM and staged service.'
    }
    if ($CertificateStatus) {
        if ($receipt.acme_empty -or ($receipt['can_issue'] -is [bool] -and $receipt['can_issue'])) {
            if ($AllowUnissued) { return [pscustomobject]@{ CanIssue=$true } }
            throw 'No issued certificate. Use -Action Certificate to retry without redeploying.'
        }
        $renew = $receipt['renew_after_utc']
        $expiry = $receipt['certificate_expires_utc']
        if ($receipt['certificate_sha256'] -isnot [string] -or $receipt['certificate_sha256'] -cnotmatch '\A[a-f0-9]{64}\z' -or
            $renew -isnot [DateTime] -or $expiry -isnot [DateTime] -or $renew.Kind -eq 'Unspecified' -or
            $expiry.Kind -eq 'Unspecified' -or $renew -ge $expiry -or $expiry.ToUniversalTime() -le [datetime]::UtcNow) {
            throw 'Missing, expired or invalid certificate evidence. Inspect the held service.'
        }
        return [pscustomobject]@{Origin="https://$($facts.Fqdn)"; VmInstanceId=$target.VmInstanceId
            CanIssue=$false; Fingerprint=$receipt.certificate_sha256; ExpiresUtc=$expiry.ToUniversalTime()
            RenewAfterUtc=$renew.ToUniversalTime(); RenewalDue=([datetime]::UtcNow -ge $renew.ToUniversalTime())}
    }
    [pscustomobject]$receipt
}

# A terminated controller may leave an Azure write pending. Never let a timer
# start another window until the operator reconciles that exact attempt.
function Start-PrivateHttpsAttempt($Directory) {
    $pending = Join-Path (Split-Path $Directory -Parent) 'https-window.pending'
    try { $file = [IO.File]::Open($pending, 'CreateNew', 'Write', 'None') }
    catch { throw "Cannot reserve HTTPS window. Check $pending and reconcile any previous attempt." }
    try {
        $file.Write([Text.Encoding]::UTF8.GetBytes($Directory))
        $file.Flush($true)
    } finally { $file.Dispose() }
    $pending
}

function Complete-PrivateHttpsAttempt($Pending,$Directory,$InstanceId) {
    $outcome = ConvertFrom-PrivateVmStatusJson (Read-PrivateVmStatusFile (Join-Path $Directory 'ingress-outcome.json') 4096)
    $stop = ConvertFrom-PrivateVmStatusJson (Read-PrivateVmStatusFile (Join-Path $Directory 'guest-stop.json') 4096)
    if ((Read-PrivateVmStatusFile $Pending 4096) -cne $Directory -or
        $outcome.verified_closed -isnot [bool] -or !$outcome.verified_closed -or
        $outcome.original_observed -isnot [bool] -or !$outcome.original_observed -or
        $stop.action -cne 'stop' -or $stop.vm_instance_id -ne $InstanceId) {
        throw "Unconfirmed HTTPS closure. Reconcile $Pending before another window."
    }
    [IO.File]::Delete($Pending)
}

function Invoke-PrivateVmHeldCertificateTrial {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][ValidatePattern('^[a-z0-9-]{2,32}$')][string]$EnvironmentName,
        [ValidateSet('Issue', 'Renew')][string]$Mode = 'Issue',
        $ApprovedBinding)
    $selection = Get-PrivateHeldHttpsSelection $EnvironmentName -ApprovedBinding $ApprovedBinding
    if (-not $PSCmdlet.ShouldProcess($selection.Facts.Fqdn, "Temporarily allow TCP443 for one held HTTPS certificate $Mode trial")) { return }
    $directory = Join-Path (Get-PrivateEnvironmentDirectory $EnvironmentName) ('certificate-' + [guid]::NewGuid().ToString('N'))
    Assert-SantaPrivateDestination $directory
    $null = [IO.Directory]::CreateDirectory($directory)
    $pending = Start-PrivateHttpsAttempt $directory
    $PSNativeCommandUseErrorActionPreference = $false
    $output = ($selection.Facts | ConvertTo-Json -Compress) | & $script:edgePython -I -B (Join-Path $server 'run_held_certificate_trial.py') $directory $Mode.ToLowerInvariant()
    if ($LASTEXITCODE -or -not $output) { throw "Certificate trial did not complete. Inspect the selected NSG and '$directory' before another action." }
    Complete-PrivateHttpsAttempt $pending $directory $selection.Target.VmInstanceId
    $certificate = ($output -join "`n") | ConvertFrom-Json
    if ($Mode -eq 'Issue' -and $certificate.PSObject.Properties['probe_timeout']) {
        Write-Warning 'External HTTPS check timed out. Access closed. Checking the saved certificate on the VM.'
        $certificate = Get-PrivateVmHeldHttpsReadiness -EnvironmentName $EnvironmentName -ApprovedBinding $ApprovedBinding -CertificateStatus
        if ($certificate.VmInstanceId -ne $selection.Target.VmInstanceId) { throw 'Certificate target changed.' }
    }
    [pscustomobject]@{ AttemptDirectory = $directory; Certificate = $certificate }
}

function Invoke-PrivateVmRestrictedHttpsWindow {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][ValidatePattern('^[a-z0-9-]{2,32}$')][string]$EnvironmentName,
        [Parameter(Mandatory)][ValidatePattern('^([0-9]{1,3}\.){3}[0-9]{1,3}/32$')][string]$SourceCidr,
        $ApprovedBinding)
    $selection = Get-PrivateHeldHttpsSelection $EnvironmentName -ApprovedBinding $ApprovedBinding -Restricted
    if (-not $PSCmdlet.ShouldProcess($selection.Facts.Fqdn, "Allow application TCP443 from $SourceCidr for up to five minutes")) { return }
    $directory = Join-Path (Get-PrivateEnvironmentDirectory $EnvironmentName) ('restricted-' + [guid]::NewGuid().ToString('N'))
    Assert-SantaPrivateDestination $directory
    $null = [IO.Directory]::CreateDirectory($directory)
    $pending = Start-PrivateHttpsAttempt $directory
    Write-Host "Restricted window evidence in '$directory'. Wait for the opening notice."
    $PSNativeCommandUseErrorActionPreference = $false
    ($selection.Facts | ConvertTo-Json -Compress) | & $script:edgePython -I -B (Join-Path $server 'run_held_certificate_trial.py') $directory restricted $SourceCidr
    if ($LASTEXITCODE) { throw "Restricted window uncertain. Inspect guest, NSG and '$directory' before retrying." }
    Complete-PrivateHttpsAttempt $pending $directory $selection.Target.VmInstanceId
}

function Invoke-PrivateVmOperatorSetup {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][ValidatePattern('^[a-z0-9-]{2,32}$')][string]$EnvironmentName,
        [Parameter(Mandatory)][ValidateSet('bootstrap', 'recover')][string]$Mode,
        [Parameter(Mandatory)][string]$Username,
        [Parameter(Mandatory)][string]$Email,
        [Parameter(Mandatory)][string]$Reason,
        [ValidatePattern('^[a-z0-9][a-z0-9-]{0,31}$')][string]$RecoveryAttempt
    )
    $Mode = $Mode.ToLowerInvariant()
    if (($Mode -eq 'recover') -ne [bool]$RecoveryAttempt) {
        throw 'Supply a recovery attempt label for recover only.'
    }
    if ($EnvironmentName -cnotmatch '^[a-z0-9-]{2,32}$' -or
        ($RecoveryAttempt -and $RecoveryAttempt -cnotmatch '^[a-z0-9][a-z0-9-]{0,31}$')) {
        throw 'Use lowercase environment and recovery attempt names.'
    }
    if ($Username.Length -gt 150 -or -not $Username.Trim() -or $Username -cne $Username.Trim() -or
        $Email.Length -gt 254 -or -not $Email.Trim() -or $Email -cne $Email.Trim() -or
        -not $Reason.Trim() -or $Reason.Length -gt 256 -or $Reason -match '[\x00-\x1f]') {
        throw 'Bounded exact operator identity and reason required.'
    }
    $values = Invoke-PrivateAzd @('env', 'get-values', '--environment', $EnvironmentName, '--output', 'json') -Json
    if ($values['AZURE_ENV_NAME'] -cne $EnvironmentName -or $values['SANTA_PRIVATE_BACKEND_INSTALL'] -cne 'true') {
        throw 'Select an azd environment with the private backend installed.'
    }
    $directory = Get-PrivateEnvironmentDirectory $EnvironmentName
    $bindingPath = $values['SANTA_OPERATOR_BINDING_PATH']
    if ($bindingPath -isnot [string] -or -not [IO.Path]::IsPathFullyQualified($bindingPath) -or
        [IO.Path]::GetFullPath($bindingPath) -cne $bindingPath -or
        [IO.Path]::GetDirectoryName($bindingPath) -cne $directory -or
        [IO.Path]::GetFileName($bindingPath) -cnotmatch '^operator-binding-[a-f0-9]{32}\.json$') {
        throw 'The selected azd environment requires its machine-produced operator binding. Complete the private VM install first.'
    }
    $instance = $values['SANTA_VM_INSTANCE_ID']
    if ($instance -isnot [string] -or $instance -cnotmatch '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$') {
        throw 'The selected azd environment has no canonical VM instance.'
    }
    $attempt = if ($Mode -eq 'bootstrap') { 'bootstrap' } else { "recover-$RecoveryAttempt" }
    $checkpoints = Join-Path $directory "operator-$instance-$attempt"
    $intent = "$checkpoints.intent"
    if ((Test-Path -LiteralPath $intent) -or (Test-Path -LiteralPath $checkpoints)) {
        throw "This setup attempt is already reserved. Inspect '$checkpoints' before a deliberate recovery."
    }
    Assert-SantaPrivateDestination $intent
    $file = Get-Item -LiteralPath $bindingPath
    if ($file -isnot [IO.FileInfo] -or $file.Length -gt 4096 -or
        ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The selected operator binding is not a bounded local file.'
    }
    $binding = Get-Content -LiteralPath $bindingPath -Raw | ConvertFrom-Json -AsHashtable
    Assert-SantaSetupBinding $binding
    if ($binding['EnvironmentName'] -cne $EnvironmentName) { throw 'The operator binding belongs to a different azd environment.' }
    Assert-PrivateProvisionedVmOutputs $values $binding
    if (-not $PSCmdlet.ShouldProcess($EnvironmentName, "Request Santa administrator $attempt and open the local browser")) { return }

    # The standard login page redirects to Entra when enabled. Probe the local form in both modes.
    Assert-PrivateOperatorHttps -Login ([uri]::new([uri]$binding.Origin, '/accounts/login/?recovery=1'))
    $stream = [IO.FileStream]::new($intent, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Flush($true) } finally { $stream.Dispose() }
    $null = [IO.Directory]::CreateDirectory($checkpoints)
    Assert-SantaPrivateDestination (Join-Path $checkpoints 'local-check')
    & (Join-Path $server 'Invoke-SantaOperatorSetup.ps1') -DeploymentBindingPath $bindingPath -Mode $Mode `
        -Username $Username -Email $Email -Reason $Reason -CheckpointDirectory $checkpoints -OpenBrowser -ReadbackOnUnknown
}

function New-PrivateSourceBundle {
    $entries = [ordered]@{}
    foreach ($name in $files) {
        $bytes = [IO.File]::ReadAllBytes((Join-Path $server $name))
        if ($bytes.Length -gt 262144) { throw 'Installer source file exceeded bound.' }
        $entries[$name] = [ordered]@{ sha256 = [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($bytes)); base64 = [Convert]::ToBase64String($bytes) }
    }
    $raw = [Text.Encoding]::UTF8.GetBytes(([ordered]@{ scope = 'private-azd-source-v1'; files = $entries } | ConvertTo-Json -Depth 6 -Compress))
    if ($raw.Length -gt 2097152) { throw 'Installer bundle exceeded bound.' }
    $memory = [IO.MemoryStream]::new()
    try {
        $zip = [IO.Compression.GZipStream]::new($memory, [IO.Compression.CompressionLevel]::Optimal, $true)
        try { $zip.Write($raw) } finally { $zip.Dispose() }
        if ($memory.Length -gt 1048576) { throw 'Compressed installer bundle exceeded bound.' }
        $compressed = $memory.ToArray()
        $archiveHash = [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($compressed))
        $encoded = [Convert]::ToBase64String($compressed)
    } finally { $memory.Dispose() }
    $chunks = @(); for ($index = 0; $index -lt $encoded.Length; $index += 24576) { $chunks += $encoded.Substring($index, [Math]::Min(24576, $encoded.Length - $index)) }
    if ($chunks.Count -gt 64) { throw 'Too many bounded installer chunks.' }
    [pscustomobject]@{ Sha256 = [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($raw)); ArchiveSha256 = $archiveHash; Chunks = $chunks }
}

function Send-PrivateInstallCommand {
    param([hashtable]$Target, [hashtable]$Command)
    $body = [IO.File]::ReadAllText((Join-Path $server 'private_install_transport.py'), [Text.UTF8Encoding]::new($false, $true))
    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($Command | ConvertTo-Json -Depth 6 -Compress)))
    $nonce = [guid]::NewGuid().ToString('N')
    $python = if ($Command.mode -ceq 'recipient') { '/usr/bin/python3' } else { 'python3' }
    $script = "set -eu`nexport AZD_PRIVATE_INSTALL_COMMAND='$encoded'`n$python -I - <<'PRIVATE_INSTALL_PY'`n$body`nPRIVATE_INSTALL_PY`nprintf '%s\n' 'SANTA_PRIVATE_TRANSPORT_DONE:$nonce'`n"
    if ([Text.Encoding]::UTF8.GetByteCount($script) -gt 65536) { throw 'Installer transport command exceeded 64KiB.' }
    $temporary = Join-Path ([IO.Path]::GetTempPath()) ('santa-private-' + [guid]::NewGuid() + '.sh')
    try {
        $file = [IO.FileStream]::new($temporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $file.Write([Text.Encoding]::UTF8.GetBytes($script)) } finally { $file.Dispose() }
        $result = Invoke-PrivateAzure @('vm', 'run-command', 'invoke', '--subscription', $Target.SubscriptionId,
            '--resource-group', $Target.ResourceGroup, '--name', $Target.VmName, '--command-id', 'RunShellScript', '--scripts', "@$temporary")
        if (-not $result.value -or @($result.value).Count -gt 4 -or @($result.value | Where-Object { $_.code -cnotmatch '/succeeded$' }).Count) { throw 'Nonterminal installer transport result.' }
        $lines = ($result.value.message -join "`n") -split '\r?\n'
        $data = @($lines | Where-Object { $_.StartsWith('SANTA_PRIVATE_INSTALL_JSON:', [StringComparison]::Ordinal) })
        $done = @($lines | Where-Object { $_.StartsWith('SANTA_PRIVATE_TRANSPORT_DONE:', [StringComparison]::Ordinal) })
        if ($data.Count -ne 1 -or $done.Count -ne 1 -or $done[0] -cne "SANTA_PRIVATE_TRANSPORT_DONE:$nonce" -or
            [Array]::IndexOf($lines, $done[0]) -lt [Array]::IndexOf($lines, $data[0]) -or $data[0].Length -gt 4096) { throw 'Installer transport receipt absent/truncated; observe same job.' }
        $value = $data[0].Substring('SANTA_PRIVATE_INSTALL_JSON:'.Length) | ConvertFrom-Json -AsHashtable
        if ($value.bundle_sha256 -cne $Command.bundle_sha256) { throw 'Installer bundle observation mismatch.' }
        $value
    } finally { if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) } }
}

function Invoke-PrivateEntraSeal {
    param([string]$EnvironmentName, [string[]]$PublicArguments = @())
    $helper = Join-Path $server 'seal_install_entra.py'
    $python = Get-Command python3 -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $python -or $IsWindows) { throw 'Entra installation requires a POSIX workstation with python3 and cryptography.' }
    $result = & $python.Source -I -B $helper $EnvironmentName @PublicArguments 2>$null
    $path = "~/.config/azd-santa/$EnvironmentName.entra"
    switch ($LASTEXITCODE) {
        0 { }
        2 { throw 'Install cryptography for the selected python3 interpreter. Verify with python3 -I -c "import cryptography".' }
        3 { throw "Create $path as a regular file owned by you, without links, and set chmod 600." }
        4 { throw "Check the four literal settings in $path against docs/operator-mfa.md. Use lowercase UUIDs and no quotes or duplicate keys." }
        default { throw 'Private Entra sealing failed. Check the selected environment and guest recipient.' }
    }
    if ($PublicArguments.Count) {
        $envelope = ConvertFrom-PrivateVmStatusJson $result
        if ($envelope.mode -cne 'install-entra') { throw 'Entra sealing failed.' }
        return $envelope
    }
}

function Invoke-PrivateVmAzdHook {
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidateSet('preprovision', 'postprovision')][string]$Phase)
    $environment = $env:AZURE_ENV_NAME
    if ($environment -cnotmatch '^[a-z0-9-]{2,32}$') { throw 'Selected private azd environment required.' }
    $values = Invoke-PrivateAzd @('env', 'get-values', '--environment', $environment, '--output', 'json') -Json
    if ($values.AZURE_ENV_NAME -cne $environment) { throw 'Selected azd environment changed.' }
    foreach ($flag in @('SANTA_PRIVATE_BACKEND_INSTALL', 'SANTA_PRIVATE_HTTPS_ORIGIN', 'SANTA_PRIVATE_ENTRA','SANTA_KEEP_RUNNING')) {
        if ($values.ContainsKey($flag) -and ($values[$flag] -isnot [string] -or $values[$flag] -cnotin @('true', 'false'))) {
            throw "$flag must be true or false."
        }
    }
    $installBackend = $values['SANTA_PRIVATE_BACKEND_INSTALL'] -ceq 'true'
    $useFreshHttps = $values['SANTA_PRIVATE_HTTPS_ORIGIN'] -ceq 'true'
    $useEntra = $values['SANTA_PRIVATE_ENTRA'] -ceq 'true'
    $persistent = $values['SANTA_KEEP_RUNNING'] -ceq 'true'
    if ($persistent -and !$useEntra) { throw 'Continuous operation requires the Entra HTTPS backend.' }
    if ($useEntra -and -not $useFreshHttps) { throw 'Entra requires SANTA_PRIVATE_HTTPS_ORIGIN=true.' }
    if ($useFreshHttps -and -not $installBackend) { throw 'Fresh HTTPS origin requires SANTA_PRIVATE_BACKEND_INSTALL=true.' }
    $directory = Get-PrivateEnvironmentDirectory $environment
    if (-not [IO.Directory]::Exists($directory)) { throw 'Selected local azd environment directory missing.' }
    if ($Phase -eq 'preprovision') {
        if ($useEntra) { Invoke-PrivateEntraSeal $environment }
        if ($values.ContainsKey('SANTA_VM_SSH_PUBLIC_KEY') -and -not [string]::IsNullOrWhiteSpace($values.SANTA_VM_SSH_PUBLIC_KEY)) { return }
        $path = Join-Path $directory 'provisioning-only.pub'
        if ([IO.File]::Exists($path)) { $public = [IO.File]::ReadAllText($path).Trim() }
        else {
            $public = New-ProvisioningPublicKey
            $stream = [IO.FileStream]::new($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
            try { $stream.Write([Text.Encoding]::ASCII.GetBytes($public)); $stream.Flush($true) } finally { $stream.Dispose() }
        }
        if ($public -cnotmatch '^ssh-rsa [A-Za-z0-9+/=]+ azd-private-provisioning-only$') { throw 'Generated provisioning artifact changed.' }
        Invoke-PrivateAzd @('env', 'set', 'SANTA_VM_SSH_PUBLIC_KEY', $public, '--environment', $environment, '--no-prompt')
        return
    }
    $target = Get-SantaPrivateVmDeploymentTarget -SubscriptionId $values.AZURE_SUBSCRIPTION_ID -EnvironmentName $environment
    Assert-PrivateProvisionedVmOutputs $values $target
    $subscription = [regex]::Escape($target.SubscriptionId); $group = [regex]::Escape($target.ResourceGroup)
    if ($values['SANTA_VM_DEPLOYMENT_ID'] -isnot [string] -or $values.SANTA_VM_DEPLOYMENT_ID -cnotmatch
        "^/subscriptions/$subscription/(?:resourceGroups/$group/)?providers/Microsoft\.Resources/deployments/[A-Za-z0-9_.()-]{1,64}$") {
        throw 'Selected canonical deployment output missing/mismatched; no installation submitted.'
    }
    if (!$persistent) {
        $shutdown = [DateTimeOffset]::UtcNow.AddHours(2).ToString('HHmm')
        $null = Invoke-PrivateAzure @('vm', 'auto-shutdown', '--subscription', $target.SubscriptionId, '--resource-group', $target.ResourceGroup, '--name', $target.VmName, '--time', $shutdown)
    }
    if (-not $installBackend) { return }
    $origin = 'https://localhost:8000'
    if ($useFreshHttps) {
        $endpoint = Get-SantaHttpsEndpointFacts -TenantId $target.TenantId -SubscriptionId $target.SubscriptionId `
            -VmInstanceId $target.VmInstanceId -EnvironmentName $environment -WaitForProvisioning
        $origin = 'https://' + $endpoint.Fqdn
    }
    $bundle = New-PrivateSourceBundle
    $observe = @{ mode = 'observe'; bundle_sha256 = $bundle.Sha256 }
    if ($useEntra) {
        $observe.entra_enabled = $true
        $observe.target = $target
        $observe.https_origin = $origin
        $observe.https_endpoint = $endpoint
    }
    $state = Send-PrivateInstallCommand $target $observe
    if ($state.state -ceq 'not-installed') {
        for ($index = 0; $index -lt $bundle.Chunks.Count; $index++) {
            $receipt = Send-PrivateInstallCommand $target @{ mode = 'chunk'; bundle_sha256 = $bundle.Sha256; archive_sha256 = $bundle.ArchiveSha256; index = $index; count = $bundle.Chunks.Count; data = $bundle.Chunks[$index] }
            if ($receipt.scope -cne 'private-azd-install-chunk' -or $receipt.index -ne $index -or $receipt.count -ne $bundle.Chunks.Count) { throw 'Source chunk delivery not confirmed; initialization not submitted.' }
        }
        if ($useEntra) {
            try {
                $recipient = Send-PrivateInstallCommand $target @{
                    mode = 'recipient'; bundle_sha256 = $bundle.Sha256; entra_enabled = $true
                    archive_sha256 = $bundle.ArchiveSha256; count = $bundle.Chunks.Count
                    target = $target; https_origin = $origin
                }
            } catch {
                throw 'Guest recipient unavailable. Check VM identity, Docker freshness, Run Command, Ubuntu apt access and python3-cryptography. No install was submitted by this attempt.'
            }
            if ($recipient.scope -cne 'private-entra-recipient' -or $recipient.vm_instance_id -cne $target.VmInstanceId -or
                $recipient.public_key -cnotmatch '^[A-Za-z0-9+/=]{500,700}$') {
                throw 'Guest Entra recipient unavailable.'
            }
            $sealed = Invoke-PrivateEntraSeal $environment @($recipient.public_key, $bundle.Sha256, $target.VmInstanceId, $origin)
            $observe.recipient_sha256 = $sealed.kid_sha256
            # Run Command addresses a VM by name. Recheck the immutable instance before delivery.
            $current = Get-SantaPrivateVmDeploymentTarget -SubscriptionId $target.SubscriptionId -EnvironmentName $environment -ExpectedTenantId $target.TenantId
            Assert-PrivateProvisionedVmOutputs $values $current
        }
        try {
            $submission = @{ mode = 'submit'; bundle_sha256 = $bundle.Sha256; archive_sha256 = $bundle.ArchiveSha256; count = $bundle.Chunks.Count; target = $target }
            if ($origin -cne 'https://localhost:8000') {
                $submission.https_origin = $origin
                $submission.https_endpoint = $endpoint
            }
            if ($useEntra) {
                $submission.entra_enabled = $true
                $submission.entra_envelope = $sealed
            }
            $state = Send-PrivateInstallCommand $target $submission
        }
        catch {
            # Submission outcome is unknown: inspect only; never submit/init again.
            $state = Send-PrivateInstallCommand $target $observe
        }
    }
    $deadline = [DateTimeOffset]::UtcNow.AddMinutes(110)
    while (-not $state.completion -or $state['state'] -ceq 'failed') {
        if ($state.scope -ceq 'private-azd-install-observation' -and $state.state -ceq 'failed' -and
            $state['bundle_sha256'] -ceq $bundle.Sha256 -and
            $state['unit'] -ceq ('azd-santa-install-' + $bundle.Sha256.Substring(0,16) + '.service')) {
            $guidance = @{
                'source-verification' = 'Check the pinned installer bundle and context for this deployment.'
                'vm-identity' = 'Check the selected VM instance, ownership tags, and configured hostname.'
                'fresh-state' = 'Check for an existing Santa runtime or service on the selected VM.'
                'docker-prerequisites' = 'Check the pinned Docker and Compose prerequisite evidence.'
                'source-build' = 'Check the retained source build and dependency image evidence.'
                'runtime-initialization' = 'Check the retained runtime initialization evidence.'
                'held-https-staging' = 'Check the pinned Caddy download and retained HTTPS staging evidence.'
            }
            $failureCode = $state['failure_code']
            if ($failureCode -is [string] -and $guidance.ContainsKey($failureCode)) {
                throw "SantaInstall.${failureCode}: $($guidance[$failureCode]) Preserve the same job and data for inspection."
            }
        }
        if ($state.scope -cne 'private-azd-install-observation' -or $state.state -in @('failed', 'inactive', 'not-installed') -or [DateTimeOffset]::UtcNow -gt $deadline) { throw 'Private install did not complete; same unit/data retained. Rerun azd observes that job, never initialization.' }
        Write-Host "Private backend job: $($state.state)/$($state.substate); observing same unit."
        Start-Sleep -Seconds 15
        $state = Send-PrivateInstallCommand $target $observe
    }
    if ($state.scope -cne 'private-azd-install-observation' -or $state.unit -cne ('azd-santa-install-' + $bundle.Sha256.Substring(0,16) + '.service') -or
        $state.completion.scope -cne 'private-azd-install-complete' -or $state.completion.bundle_sha256 -cne $bundle.Sha256) { throw 'Installer completion binding invalid.' }
    $outputs = $state.completion.outputs
    if ($outputs.Origin -cne $origin) { throw 'Installer origin differs from selected fresh profile.' }
    foreach ($key in $target.Keys) { if ($outputs[$key] -cne $target[$key]) { throw 'Installer completed on another target.' } }
    $suffix = [guid]::NewGuid().ToString('N')
    $binding = Complete-SantaBackendInstallation -InstallationOutputs $outputs -DeploymentId $values.SANTA_VM_DEPLOYMENT_ID `
        -InstallationReceiptPath (Join-Path $directory "installation-$suffix.json") -OperatorBindingPath (Join-Path $directory "operator-binding-$suffix.json")
    Invoke-PrivateAzd @('env', 'set', 'SANTA_OPERATOR_BINDING_PATH', $binding.Path, '--environment', $environment, '--no-prompt')
    Write-Host 'Private backend initialized and binding recorded. Native HTTPS/browser/MFA acceptance remains pending.'
}

Export-ModuleMember -Function Get-PrivateVmStatus, Invoke-PrivateVmAzdHook, Invoke-PrivateVmOperatorSetup, Get-PrivateVmHeldHttpsReadiness, Invoke-PrivateVmHeldCertificateTrial, Invoke-PrivateVmRestrictedHttpsWindow
