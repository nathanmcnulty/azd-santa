#Requires -Version 7.6
<#
.SYNOPSIS
Manage one disposable Entra-only Zentral lab in West US 2.
.DESCRIPTION
Up combines Install and Certificate. Add -RegisterOperator with -TenantId,
-OperatorObjectId and -ExpectedAccount for delegated single-user Entra setup.
Add -SetupSignIn to open and close a process-only Graph session for Up
with -RegisterOperator or for RemoveOperator. Otherwise bring a setup session.
Up with -BackupKeyFile creates a separate policy store and recovery file.
Use -RestoreFrom with that file on a replacement. Enroll finishes recovery.
Stop deallocates the selected VM. Resume starts that same deallocated VM
with auto-shutdown. Retire deletes the verified disposable group.
Plan (offline), Up and Install require -SubscriptionId. Register the Web callback
and prepare ~/.config/azd-santa/<environment>.entra before a fresh Install.
Certificate reuses ACME account files and issues only if certificate storage is absent.
CertificateStatus checks stored TLS state without opening ingress. Maintain
requires -ExpectedVmInstanceId and offers renewal only in the final third.
Open requires -SourceCidr (one public IPv4 /32). Wait for the opening notice.
Enroll and Status require -Account (cached Azure CLI UPN), -OperatorObjectId
and -PrivateDirectory (existing absolute POSIX 0700 directory outside Git).
Backup checks the current policy against storage using the Status inputs.
StartSync, CheckSync and StopSync use the Status inputs and -SourceCidr.
StartPortal, CheckPortal and StopPortal use -SourceCidr for browser access before enrollment.
Add -Portal to sync commands for the same access alongside device HTTPS.
Enroll also requires -Serial and -HardwareUuid. Keep export.mobileconfig and
its sidecars private. Use Status with the same directory after an unknown result.
.EXAMPLE
./Invoke-SantaZentralServer.ps1 -EnvironmentName lab01 -SubscriptionId $subscription
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][ValidatePattern('\A[a-z0-9][a-z0-9-]{1,31}\z', Options='None')][string]$EnvironmentName,
    [ValidateSet('Plan','Up','AddReadOnlyGroup','RemoveOperator','Install','Stop','Resume','Retire','Certificate','CertificateStatus','Maintain','Open','StartPortal','CheckPortal','StopPortal','Enroll','Status','Backup','StartSync','CheckSync','StopSync','MaintainSync')][string]$Action = 'Plan',
    [switch]$ManagedSignIn, [switch]$KeepRunning, [switch]$RegisterOperator, [switch]$SetupSignIn, [switch]$AdminGroup, [switch]$ReadOnlyGroup, [guid]$TenantId, [string]$ExpectedAccount,
    [guid]$SubscriptionId, [guid]$ExpectedVmInstanceId, [string]$SourceCidr, [switch]$Portal, [string]$Account, [guid]$OperatorObjectId,
    [string]$Serial, [guid]$HardwareUuid, [string]$PrivateDirectory,
    [string]$BackupKeyFile, [string]$RestoreFrom,
    [ValidatePattern('\A[0-9]{8}T[0-9]{6}Z-[a-f0-9]{32}\.santa\z',Options='None')][string]$Snapshot
)
$ErrorActionPreference = 'Stop'
$flags = 'SANTA_PRIVATE_BACKEND_INSTALL','SANTA_PRIVATE_HTTPS_ORIGIN','SANTA_PRIVATE_ENTRA'
$syncAction = $Action -in 'StartSync','CheckSync','StopSync','MaintainSync'
if ($Portal -and !$syncAction) { throw 'Use -Portal with a sync command only.' }
if ($ManagedSignIn -and !$RegisterOperator) { throw 'ManagedSignIn requires Up -RegisterOperator.' }
if ($KeepRunning -and $Action -notin 'Up','Resume') { throw 'KeepRunning requires Up or Resume.' }
if ($RegisterOperator -and $Action -ne 'Up') { throw 'RegisterOperator requires Up.' }
if ($ReadOnlyGroup -and !$RegisterOperator) { throw 'ReadOnlyGroup requires Up -RegisterOperator. For an existing lab use AddReadOnlyGroup.' }
$directoryAction = $RegisterOperator -or $Action -in 'RemoveOperator','AddReadOnlyGroup'
if (($SetupSignIn -or $AdminGroup) -and !$directoryAction) { throw 'SetupSignIn requires Up -RegisterOperator, AddReadOnlyGroup or RemoveOperator. The same applies to AdminGroup.' }
if ($directoryAction) {
    if ($IsWindows -or !$SubscriptionId -or $SubscriptionId -eq [guid]::Empty -or
        !$OperatorObjectId -or $OperatorObjectId -eq [guid]::Empty -or !$TenantId -or $TenantId -eq [guid]::Empty -or
        [string]::IsNullOrWhiteSpace($ExpectedAccount)) {
        throw 'Use Linux or macOS with SubscriptionId, TenantId, OperatorObjectId and ExpectedAccount.'
    }
    $registration = @{EnvironmentName=$EnvironmentName; SubscriptionId=$SubscriptionId; TenantId=$TenantId
        ExpectedAccount=$ExpectedAccount; OperatorObjectId=$OperatorObjectId}
    if ($ReadOnlyGroup) { $registration.ReadOnlyGroup = $true }
} else { $registration = $null }
$controller = Join-Path $PSScriptRoot '../server/policy_control.py'
$policyFile = if ($RestoreFrom) { $RestoreFrom } else { $BackupKeyFile }
$selection = if ($Snapshot) { $Snapshot } elseif ($RestoreFrom) { 'latest' } else { 'new' }
if (($Snapshot -and !$RestoreFrom) -or ($RestoreFrom -and $BackupKeyFile) -or
    ($policyFile -and (!$RegisterOperator -or $IsWindows -or ![IO.Path]::IsPathFullyQualified($policyFile)))) {
    throw 'Use Up -RegisterOperator with one absolute -BackupKeyFile or -RestoreFrom path. Snapshot requires RestoreFrom.'
}
if ($policyFile) {
    & python3 -I -B $controller plan $policyFile $ExpectedAccount $selection $EnvironmentName $SubscriptionId $TenantId
    if ($LASTEXITCODE) { throw 'Check the recovery file, its owner-only directory and the selected subscription.' }
}
if ($Action -in 'Plan','Install','Up') {
    if (!$SubscriptionId -or $SubscriptionId -eq [guid]::Empty) { throw 'Supply -SubscriptionId.' }
    $prefix = $SubscriptionId.ToString('N').Substring(0,16)
    $origin = "https://santa-$prefix-$EnvironmentName-vm.westus2.cloudapp.azure.com"
    [pscustomobject]@{ EnvironmentName=$EnvironmentName; SubscriptionId=$SubscriptionId; Location='westus2'
        Origin=$origin; CallbackUri="$origin/accounts/entra/callback/" }
    if ($Action -eq 'Plan') { return }
}

$vm = Import-Module (Join-Path $PSScriptRoot 'PrivateVmInstall.psm1') -PassThru
if ($Action -in 'Install','Up') {
    if (Test-Path -LiteralPath (Join-Path $PSScriptRoot ".azure/$EnvironmentName")) {
        throw 'Install requires a fresh nested azd environment. Inspect any previous attempt.'
    }
    if (!$RegisterOperator) { & $vm { param($name) Invoke-PrivateEntraSeal $name } $EnvironmentName }
    $operation = "Create nested environment and provision Entra lab in $SubscriptionId"
    if ($RegisterOperator) {
        $operation += ". Register an app in $TenantId as $ExpectedAccount, assign Santa.Operator and consent to openid profile for $OperatorObjectId only"
    }
    if ($ReadOnlyGroup) { $operation += '. Create an empty Santa read-only group' }
    if ($RegisterOperator) { $operation += '. Create an empty security group whose direct members receive full Zentral administration' }
    if ($ManagedSignIn) {
        $operation += '. Create and federate a dedicated VM identity for Entra sign-in'
        $flags += 'SANTA_OPERATOR_FEDERATION'
    }
    if ($KeepRunning) { $operation += '. Keep the billable VM running without an automatic shutdown' }
    if ($policyFile) {
        $operation += ". Configure a VM identity and a separate policy store with container-level create/read access. Selection: $selection"
    }
    if (!$PSCmdlet.ShouldProcess($origin, $operation)) { return }
    if ($policyFile) {
        & python3 -I -B $controller preflight $policyFile $ExpectedAccount $selection $EnvironmentName $SubscriptionId $TenantId
        if ($LASTEXITCODE) { throw 'Check policy storage and confirm the previous VM was retired. No app or VM created.' }
    }
} elseif ($Action -eq 'AddReadOnlyGroup') {
    if (!$PSCmdlet.ShouldProcess("$EnvironmentName in $TenantId", 'Create and assign an empty Santa read-only group')) { return }
} elseif ($Action -eq 'RemoveOperator') {
    $operation = 'Remove the recorded Zentral app, operator assignment and consent'
    $operation += ' and recorded empty security groups'
    if (!$PSCmdlet.ShouldProcess("$EnvironmentName in $TenantId for $OperatorObjectId", $operation)) { return }
}

# Never replace or disconnect a session that belongs to the caller.
$ownSession = $false
try {
    if ($SetupSignIn) {
        if (Get-MgContext -ErrorAction Stop) { throw 'Use a fresh PowerShell session for SetupSignIn or omit it to use your existing setup session.' }
        $scopes = 'Application.ReadWrite.All','AppRoleAssignment.ReadWrite.All','DelegatedPermissionGrant.ReadWrite.All'
        $scopes += 'Group.ReadWrite.All'
        $ownSession = $true
        Connect-MgGraph -TenantId $TenantId -LoginHint $ExpectedAccount -Scopes $scopes -ContextScope Process -NoWelcome -ErrorAction Stop | Out-Null
        Set-MgRequestContext -MaxRetry 0 -ClientTimeout 30 -Confirm:$false -ErrorAction Stop | Out-Null
    }
    if ($Action -eq 'AddReadOnlyGroup') {
        & "$PSScriptRoot/Invoke-SantaZentralIdentity.ps1" @registration -Action AddReadOnlyGroup -Confirm:$false
        return
    }
    if ($Action -eq 'RemoveOperator') {
        & "$PSScriptRoot/Invoke-SantaZentralIdentity.ps1" @registration -Action Remove -Confirm:$false
        return
    }
    if ($Action -in 'Install','Up') {
        & $vm {
            param($name,$subscription,$settings,$identity,$registration,$file,$snapshotName,$continuous)
            $group = "rg-azd-santa-vm-$name"
            Write-Host "Checking that $group is unused in $subscription."
            $exists = Invoke-PrivateAzure @('group','exists','--subscription',"$subscription",'--name',$group) -SingleDocument
            if ($exists -isnot [bool] -or $exists) { throw "Cannot confirm $group is absent. Inspect the subscription or choose a fresh name." }
            if ($registration) {
                if ($IsWindows) { throw 'Registration requires Linux or macOS.' }
                & python3 -I -B -c 'import cryptography' 2>$null
                if ($LASTEXITCODE) { throw 'Install Python 3 cryptography before registration.' }
                $selected = Invoke-PrivateAzure @('account','show','--subscription',"$subscription") -SingleDocument
                if ($selected.tenantId -ne "$($registration.TenantId)" -or $selected.id -ne "$subscription" -or
                    $selected.state -ne 'Enabled') { throw 'Azure subscription and Entra tenant mismatch.' }
                $null = & $identity @registration -Action Register -ManagedSignIn:('SANTA_OPERATOR_FEDERATION' -in $settings) -Confirm:$false
                Invoke-PrivateEntraSeal $name
            }
            $stage = "Creating nested azd environment $name"
            try {
                Write-Host $stage
                Invoke-PrivateAzd @('env','new',$name,'--subscription',"$subscription",'--location','westus2','--no-prompt')
                foreach ($flag in $settings) {
                    $stage = "Setting $flag"
                    Write-Host $stage
                    Invoke-PrivateAzd @('env','set',$flag,'true','--environment',$name,'--no-prompt')
                }
                if ($continuous) {
                    Invoke-PrivateAzd @('env','set','SANTA_KEEP_RUNNING','true','--environment',$name,'--no-prompt')
                }
                if ($file) {
                    foreach ($pair in @(@('SANTA_POLICY_BACKUP','true'),@('SANTA_POLICY_FILE',$file),@('SANTA_POLICY_SELECTION',$snapshotName))) {
                        Invoke-PrivateAzd @('env','set',$pair[0],$pair[1],'--environment',$name,'--no-prompt')
                    }
                }
                $stage = "Running azd up for $name"
                Write-Host "$stage. Provisioning and backend installation can take several minutes. Output is suppressed."
                Invoke-PrivateAzd @('up','--environment',$name,'--no-prompt')
                Write-Host 'azd up completed. Browser sign-in and device health remain unverified.'
            } catch {
                throw "$stage failed. Inspect the nested azd environment and $group deployment before further action. Do not retry Install."
            }
        } $EnvironmentName $SubscriptionId $flags "$PSScriptRoot/Invoke-SantaZentralIdentity.ps1" $registration $policyFile $selection $KeepRunning
        if ($Action -eq 'Install') { return }
    }

    $path,$binding = & $vm {
        param($name,$settings)
        $values = Invoke-PrivateAzd @('env','get-values','--environment',$name,'--output','json','--no-prompt') -Json -SingleDocument
        foreach ($flag in $settings) {
            if ($values[$flag] -isnot [string] -or $values[$flag] -cne 'true') { throw 'Select an installed Entra HTTPS lab.' }
        }
        $file = $values['SANTA_OPERATOR_BINDING_PATH']
        if ($values['AZURE_ENV_NAME'] -cne $name -or $file -isnot [string] -or
            [IO.Path]::GetDirectoryName($file) -cne (Get-PrivateEnvironmentDirectory $name) -or
            [IO.Path]::GetFileName($file) -cnotmatch '\Aoperator-binding-[a-f0-9]{32}\.json\z') { throw 'Wrong environment or binding path.' }
        try {
            Assert-SantaPrivateDestination (Join-Path (Get-PrivateEnvironmentDirectory $name) ("path-check-" + [guid]::NewGuid()))
            $bound = ConvertFrom-PrivateVmStatusJson (Read-PrivateVmStatusFile $file 4096)
            Assert-SantaSetupBinding $bound
            Assert-PrivateProvisionedVmOutputs $values $bound
            if ($bound.EnvironmentName -cne $name) { throw 'Environment mismatch.' }
        } catch { throw 'Invalid or mismatched operator binding.' }
        $file,$bound
    } $EnvironmentName $flags

    if ($Action -eq 'Up') {
        if ($binding.Origin -cne $origin -or $binding.SubscriptionId -ne "$SubscriptionId" -or
            ($RegisterOperator -and $binding.TenantId -ne "$TenantId")) { throw 'Installed target differs from the approved lab.' }
        if ($ManagedSignIn) {
            $registration.Remove('ReadOnlyGroup')
            & "$PSScriptRoot/Invoke-SantaZentralIdentity.ps1" @registration -Action Federate -VmInstanceId $binding.VmInstanceId -Confirm:$false
        }
        if ($policyFile) {
            @{binding=$binding} | ConvertTo-Json -Depth 8 -Compress |
                & python3 -I -B $controller provision $policyFile $ExpectedAccount $selection $EnvironmentName $SubscriptionId $TenantId
            if ($LASTEXITCODE) { throw 'Inspect policy storage before enrollment. Do not repeat Up.' }
            Write-Host 'Keep the recovery file separately from this workstation and storage account. Enroll will finish policy setup.'
        }
        $Action = 'Certificate'
    }
} finally {
    if ($ownSession -and (Get-MgContext -ErrorAction Stop)) {
        Disconnect-MgGraph -ErrorAction Stop | Out-Null
    }
}
if ($Action -eq 'Retire') {
    $retire = @{EnvironmentName=$EnvironmentName; TenantId=$binding.TenantId
        SubscriptionId=$binding.SubscriptionId; VmInstanceId=$binding.VmInstanceId}
    $saved = & $vm {
        param($name)
        Invoke-PrivateAzd @('env','get-values','--environment',$name,'--output','json','--no-prompt') -Json -SingleDocument
    } $EnvironmentName
    if ($saved['SANTA_POLICY_BACKUP'] -ceq 'true') {
        $location = & python3 -I -B $controller location $saved['SANTA_POLICY_FILE'] unused latest $EnvironmentName $binding.SubscriptionId $binding.TenantId
        if ($LASTEXITCODE) { throw 'Verify the separate recovery file before retiring this server.' }
        $store = $location | ConvertFrom-Json
        $retire.PolicyAccount = $store.account
        $retire.PolicySource = $store.source
    }
    & "$PSScriptRoot/Remove-SantaVmLab.ps1" @retire
    return
}
if ($Action -in 'Resume','Stop') {
    $operation = if ($Action -eq 'Resume') { 'Set auto-shutdown two hours ahead and start the billable VM' } else { 'Deallocate the lab VM' }
    if (!$PSCmdlet.ShouldProcess("$($binding.VmId) ($($binding.VmInstanceId))",$operation)) { return }
    & $vm {
        param($approved,$task,$continuous)
        if ($continuous) {
            $selected = Invoke-PrivateAzd @('env','get-values','--environment',$approved.EnvironmentName,'--output','json','--no-prompt') -Json -SingleDocument
            if ($selected['SANTA_KEEP_RUNNING'] -cne 'true') { throw 'Resume without shutdown requires a continuous deployment.' }
        }
        function Confirm-SelectedVm {
            $current = Get-SantaPrivateVmDeploymentTarget -SubscriptionId $approved.SubscriptionId -EnvironmentName $approved.EnvironmentName `
                -StrictIdentity -ExpectedTenantId $approved.TenantId -ReadAzure { param($Arguments) Invoke-PrivateAzure -Arguments $Arguments -SingleDocument }
            Assert-PrivateStatusBinding $approved $current
        }
        if ($task -eq 'Stop') {
            Confirm-SelectedVm
            $null = Invoke-PrivateAzure @('vm','deallocate','--ids',$approved.VmId)
            return Get-PrivateVmStatus -EnvironmentName $approved.EnvironmentName
        }
        $pending = Join-Path (Get-PrivateEnvironmentDirectory $approved.EnvironmentName) 'https-window.pending'
        if ([IO.Path]::Exists($pending)) { throw "Reconcile $pending before starting the VM." }
        $before = Get-PrivateVmStatus -EnvironmentName $approved.EnvironmentName
        if ($before.Check -cne 'verified' -or $before.SavedEvidence -cne 'matching-local-receipt-and-binding' -or
            $before.PowerState -cne 'deallocated') { throw 'Resume requires the verified deallocated installation.' }
        Confirm-SelectedVm
        if (!$continuous) {
            $shutdown = [DateTimeOffset]::UtcNow.AddHours(2).ToString('HHmm')
            $null = Invoke-PrivateAzure @('vm','auto-shutdown','--subscription',$approved.SubscriptionId,
                '--resource-group',$approved.ResourceGroup,'--name',$approved.VmName,'--time',$shutdown)
        }
        Confirm-SelectedVm
        $null = Invoke-PrivateAzure @('vm','start','--ids',$approved.VmId)
        $after = Get-PrivateVmStatus -EnvironmentName $approved.EnvironmentName
        Confirm-SelectedVm
        if ($after.Check -cne 'verified' -or $after.SavedEvidence -cne 'matching-local-receipt-and-binding' -or
            $after.PowerState -cne 'running') { throw 'Start submitted. Inspect VM status before taking further action.' }
        $after
    } $binding $Action $KeepRunning
    return
}
if ($Action -in 'CertificateStatus','Maintain') {
    if ($Action -eq 'Maintain' -and (!$ExpectedVmInstanceId -or $ExpectedVmInstanceId -eq [guid]::Empty -or
        $binding.VmInstanceId -ne "$ExpectedVmInstanceId")) { throw 'Use the expected VM instance ID from CertificateStatus.' }
    $operation = 'Inspect the stored certificate via guest Run Command'
    if ($Action -eq 'Maintain') { $operation += ' and temporarily open public TCP443 for held-only renewal if due' }
    if (!$PSCmdlet.ShouldProcess($binding.Origin,$operation)) { return }
    $options = @{EnvironmentName=$EnvironmentName; ApprovedBinding=$binding; CertificateStatus=$true}
    $before = & $vm { param($opts) Get-PrivateVmHeldHttpsReadiness @opts } $options
    if ($Action -eq 'CertificateStatus' -or !$before.RenewalDue) { return $before }

    $trial = & $vm {
        param($approved)
        Invoke-PrivateVmHeldCertificateTrial -EnvironmentName $approved.EnvironmentName -ApprovedBinding $approved -Mode Renew -Confirm:$false
    } $binding
    $after = & $vm { param($opts) Get-PrivateVmHeldHttpsReadiness @opts } $options
    $observed = $trial.Certificate
    if ($observed.previous_certificate.certificate_sha256 -cne $before.Fingerprint -or
        $observed.http_status -ne 503 -or $observed.certificate_sha256 -cne $after.Fingerprint -or
        $observed.certificate_expires_utc.ToUniversalTime() -ne $after.ExpiresUtc -or
        $observed.renewal_observed -isnot [bool] -or
        $observed.renewal_observed -ne ($before.Fingerprint -cne $after.Fingerprint) -or
        ($observed.renewal_observed -and $after.ExpiresUtc -le $before.ExpiresUtc)) {
        throw "Certificate readback mismatch. Inspect $($trial.AttemptDirectory)."
    }
    if (!$observed.renewal_observed) { Write-Warning 'Caddy retained the current certificate. Check its expiry before the next run.' }
    $after | Add-Member -NotePropertyName RenewalObserved -NotePropertyValue $observed.renewal_observed -PassThru
    return
}
if ($Action -in 'Certificate','Open') {
    $operation = 'Run guest readiness and temporarily open TCP443 to issue if missing'
    if ($Action -eq 'Open') {
        if ($SourceCidr -cnotmatch '\A([0-9]{1,3}\.){3}[0-9]{1,3}/32\z') { throw 'Supply -SourceCidr (IPv4 /32).' }
        $operation = "Allow HTTPS from $SourceCidr for up to five minutes"
    }
    if (!$PSCmdlet.ShouldProcess($binding.Origin,$operation)) { return }

    & $vm {
        param($approved,$task,$cidr)
        $name = $approved.EnvironmentName
        if ($task -eq 'Open') {
            Write-Host "After the opening notice, visit $($approved.Origin)/accounts/login/"
            Invoke-PrivateVmRestrictedHttpsWindow -EnvironmentName $name -ApprovedBinding $approved -SourceCidr $cidr -Confirm:$false
            return
        }
        if ([IO.Path]::Exists((Join-Path (Get-PrivateEnvironmentDirectory $name) 'https-window.pending'))) {
            throw 'Reconcile the previous HTTPS window first.'
        }
        $ready = Get-PrivateVmHeldHttpsReadiness -EnvironmentName $name -ApprovedBinding $approved -CertificateStatus -AllowUnissued
        if ($ready.CanIssue -isnot [bool]) { throw 'Missing certificate readiness evidence.' }
        if (!$ready.CanIssue) { return $ready }
        Invoke-PrivateVmHeldCertificateTrial -EnvironmentName $name -ApprovedBinding $approved -Mode Issue -Confirm:$false
    } $binding $Action $SourceCidr
    return
}

function Invoke-PersistentHttps([string]$Task, $Uuid, [bool]$Browser) {
    & $vm {
        param($approved,$task,$source,$uuid,$browser)
        $network = @{}
        if ($task -in 'stop','check','maintain') { $network.DeviceSource = $source }
        $selected = Get-PrivateHeldHttpsSelection $approved.EnvironmentName -Restricted -ApprovedBinding $approved @network
        $parent = Get-PrivateEnvironmentDirectory $approved.EnvironmentName
        if ($task -ne 'stop' -and [IO.Path]::Exists((Join-Path $parent 'https-window.pending'))) {
            throw 'Reconcile the previous HTTPS window first.'
        }
        $directory = Join-Path $parent ('device-' + [guid]::NewGuid().ToString('N'))
        Assert-SantaPrivateDestination $directory
        $null = [IO.Directory]::CreateDirectory($directory,[IO.UnixFileMode]448)
        $request = @{ facts=$selected.Facts; source=$source; device=@{action=$task;uuid=$uuid;portal=$browser} }
        $output = ($request | ConvertTo-Json -Compress -Depth 6) |
            & $script:edgePython -I -B (Join-Path $server 'run_held_certificate_trial.py') $directory device
        if ($LASTEXITCODE -or !$output) { throw "Persistent HTTPS unconfirmed. Inspect the listener, network and $directory." }
        $output | ConvertFrom-Json
    } $binding $Task $SourceCidr $Uuid $Browser
    if ($Browser -and $Task -in 'start','check') {
        Write-Host "Santa dashboard: $($binding.Origin)/accounts/login/"
    }
}

if ($syncAction -or $Action -in 'StartPortal','CheckPortal','StopPortal') {
    if ($SourceCidr -cnotmatch '\A([0-9]{1,3}\.){3}[0-9]{1,3}/32\z') { throw 'Supply -SourceCidr (IPv4 /32).' }
    $task = @{StartSync='start';CheckSync='check';StopSync='stop';MaintainSync='maintain';StartPortal='start';CheckPortal='check';StopPortal='stop'}[$Action]
    $access = if (!$syncAction) { 'Entra dashboard only' } elseif ($Portal) { 'one Mac and Entra dashboard' } else { 'one Mac only' }
    $operation = "$task persistent HTTPS from $SourceCidr ($access)"
    if ($task -eq 'maintain') {
        if (!$ExpectedVmInstanceId -or $binding.VmInstanceId -ne "$ExpectedVmInstanceId") { throw 'Maintenance requires the expected VM instance ID.' }
        $operation += '. When due, pause HTTPS and temporarily admit public TLS for certificate renewal only'
    }
    if (!$PSCmdlet.ShouldProcess($binding.Origin,$operation)) { return }
    if (!$syncAction) {
        Invoke-PersistentHttps $task $null $true
        return
    }
}

if ($Account -cnotmatch '\A[A-Za-z0-9.+_-]+@[A-Za-z0-9.-]+\z' -or !$OperatorObjectId -or $OperatorObjectId -eq [guid]::Empty) {
    throw 'Supply -Account (cached Azure CLI UPN) and -OperatorObjectId.'
}
if ($Action -eq 'Enroll') {
    if ([string]::IsNullOrWhiteSpace($Serial) -or !$HardwareUuid -or $HardwareUuid -eq [guid]::Empty) { throw 'Supply -Serial and -HardwareUuid.' }
} elseif ($PSBoundParameters.ContainsKey('Serial') -or $PSBoundParameters.ContainsKey('HardwareUuid')) {
    throw 'Status uses only the saved device intent.'
}
if ($IsWindows -or ![IO.Path]::IsPathFullyQualified($PrivateDirectory) -or
    [IO.Path]::TrimEndingDirectorySeparator($PrivateDirectory) -cne [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($PrivateDirectory))) {
    throw 'Supply a canonical absolute POSIX -PrivateDirectory.'
}
$directory = Get-Item -LiteralPath $PrivateDirectory -Force
if ($directory -isnot [IO.DirectoryInfo] -or [int]$directory.UnixFileMode -ne 448 -or
    $directory.UnixStat.UserId -ne [int](& id -u)) { throw 'Use an existing owner-only directory (0700).' }
for ($parent = $directory; $parent; $parent = $parent.Parent) {
    if (($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $parent.Name -eq '.git' -or
        (Test-Path -LiteralPath (Join-Path $parent.FullName '.git'))) { throw 'Choose a non-link directory outside Git.' }
}

$username = "entra-$($binding.TenantId)-$OperatorObjectId"
$pilot = Join-Path $PSScriptRoot '../server/Invoke-SantaPilotEnrollment.ps1'
$options = @{ DeploymentBindingPath=$path; Account=$Account; OperatorUsername=$username
    OperatorEmail="$username@example.invalid"; PrivateOutputPath=(Join-Path $directory.FullName 'export.mobileconfig') }
if ($Action -eq 'Backup') {
    $saved = & $vm {
        param($name)
        Invoke-PrivateAzd @('env','get-values','--environment',$name,'--output','json','--no-prompt') -Json -SingleDocument
    } $EnvironmentName
    if ($saved['SANTA_POLICY_BACKUP'] -cne 'true' -or !$saved['SANTA_POLICY_FILE'] -or !$saved['SANTA_POLICY_SELECTION']) {
        throw 'This deployment has no policy backup configuration.'
    }
    $intent = Get-Item -LiteralPath ($options.PrivateOutputPath + '.intent.json') -Force
    if ($intent.LinkTarget -or $intent.Length -gt 16384) { throw 'Invalid enrollment intent.' }
    $raw = Get-Content -LiteralPath $intent.FullName -Raw
    $enrollment = $raw | ConvertFrom-Json -AsHashtable
    if ($enrollment.binding.VmInstanceId -cne $binding.VmInstanceId -or $enrollment.request.operator_username -cne $username -or
        $enrollment.request.origin -cne $binding.Origin) { throw 'Enrollment differs.' }
    if (!$PSCmdlet.ShouldProcess($binding.Origin,'Verify the recovery key and save any policy changes to the selected store')) { return }
    $report = $raw | & python3 -I -B $controller backup $saved['SANTA_POLICY_FILE'] $Account $saved['SANTA_POLICY_SELECTION'] $EnvironmentName $binding.SubscriptionId $binding.TenantId
    if ($LASTEXITCODE -or !$report) { throw 'Backup unconfirmed. Keep the VM and check the recovery file and backup job.' }
    $report | ConvertFrom-Json
    return
}
if ($syncAction) {
    $intent = $options.PrivateOutputPath + '.intent.json'
    $file = Get-Item -LiteralPath $intent -Force
    if ($file.LinkTarget -or $file.Length -gt 16384) { throw 'Invalid enrollment intent.' }
    $original = Get-FileHash -LiteralPath $intent
    $saved = Get-Content -LiteralPath $intent -Raw | ConvertFrom-Json -AsHashtable
    if ($saved.scope -cne 'one-pilot-enrollment-attempt-v1' -or $saved.binding.VmInstanceId -cne $binding.VmInstanceId -or
        $saved.request.operator_username -cne $username -or $saved.request.origin -cne $binding.Origin) { throw 'Enrollment differs.' }
    if ($task -eq 'start') {
        $null = & $pilot @options -Action Status
        if ((Get-FileHash -LiteralPath $intent).Hash -cne $original.Hash) { throw 'Enrollment changed.' }
    }
    if (!$saved.request.hardware_uuid) { throw 'Missing enrolled Mac identity.' }
    Invoke-PersistentHttps $task $saved.request.hardware_uuid $Portal.IsPresent
    return
}
if ($Action -eq 'Status') {
    if ($PSCmdlet.ShouldProcess($binding.Origin,'Run guest enrollment status for saved intent')) { & $pilot @options -Action Status }
    return
}
$options.Serial = $Serial
$options.HardwareUuid = $HardwareUuid
$plan = & $pilot @options -Action Plan
if ($plan.scope -cne 'santa-pilot-enrollment-plan-v1') { throw 'Enrollment plan failed.' }
if ($WhatIfPreference) { $plan }
$saved = & $vm {
    param($name)
    Invoke-PrivateAzd @('env','get-values','--environment',$name,'--output','json','--no-prompt') -Json -SingleDocument
} $EnvironmentName
$operation = "Create one Monitor enrollment for $Serial and export private profile"
if ($saved['SANTA_POLICY_BACKUP'] -ceq 'true') {
    $policyFile = $saved['SANTA_POLICY_FILE']
    $selection = $saved['SANTA_POLICY_SELECTION']
    if (!$policyFile -or !$selection) { throw 'Missing saved policy selection.' }
    $operation += ". Apply policy choice $selection to this unused enrollment and enable hourly backup"
}
if ($PSCmdlet.ShouldProcess($binding.Origin,$operation)) {
    $created = & $pilot @options -Action Create -ReadbackOnUnknown
    if ($policyFile) {
        Get-Content -LiteralPath ($options.PrivateOutputPath + '.intent.json') -Raw |
            & python3 -I -B $controller enroll $policyFile $Account $selection $EnvironmentName $binding.SubscriptionId $binding.TenantId
        if ($LASTEXITCODE) { throw 'Enrollment created but policy setup unconfirmed. Keep the Mac disconnected. Do not repeat Enroll.' }
    }
    $created
}
