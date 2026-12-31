#Requires -Version 7.6
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory,Position=0)]
    [ValidatePattern('\A[a-z0-9][a-z0-9-]{1,31}\z',Options='None')][string]$EnvironmentName,
    [Parameter(Position=1)]
    [ValidateSet('Status','Check','Stop','Resume','Backup','Maintain','Recover','Enroll')]
    [string]$Action='Status',
    [ValidateSet('Dashboard','Combined','Device')][string]$Mode,
    [string]$PrivateDirectory=(Join-Path $HOME $EnvironmentName)
)
$ErrorActionPreference = 'Stop'
$lab = @{EnvironmentName=$EnvironmentName}
if ($Mode -and $Action -notin 'Check','Maintain') { throw 'Mode applies only to Check and Maintain.' }
if ($Action -eq 'Status') { & "$PSScriptRoot/Status.ps1" @lab; return }
if ($IsWindows) { throw 'Run guided administration on the Linux or macOS setup workstation.' }
$folder = Join-Path $PSScriptRoot '../experiments/vm'
$server = Join-Path $folder 'Invoke-SantaZentralServer.ps1'
$vm = Import-Module "$folder/PrivateVmInstall.psm1" -PassThru
. "$folder/ZentralContext.ps1"
$context = Get-SantaZentralContext $vm $EnvironmentName
$binding = $context.Binding
$instance = $binding.VmInstanceId

# The server rechecks its own binding and confirms changes against the target.
if ($Action -in 'Stop','Resume') {
    $continuous = $Action -eq 'Resume' -and $context.KeepRunning
    & $server @lab -Action $Action -KeepRunning:$continuous -ExpectedVmInstanceId $instance
    return
}
if ($Action -in 'Backup','Recover' -and (!$context.BackupEnabled -or !$context.PolicyFile)) {
    throw 'No saved recovery file for this environment. Check the policy backup settings.'
}
if ($Action -eq 'Recover') {
    $exists = & $vm {
        param($target)
        Invoke-PrivateAzure @('group','exists','--subscription',$target.SubscriptionId,'--name',$target.ResourceGroup) -SingleDocument
    } $binding
    if ($exists -isnot [bool] -or $exists) { throw 'Confirm retirement of the previous VM group before recovery.' }
    $revision = (Get-Content "$folder/../server/zentral-source.lock.json" -Raw | ConvertFrom-Json).commit
    $directory = Get-SantaEnrollmentDirectory $PrivateDirectory
    $intent = Join-Path $directory.FullName 'export.mobileconfig.intent.json'
    $transport = Import-Module "$folder/../server/PilotEnrollmentTransport.psm1" -PassThru
    $operator = & $transport {
        param($target,$path,$pin)
        $file = Get-Item -LiteralPath $path -Force
        if ($file -isnot [IO.FileInfo] -or $file.LinkTarget -or $file.Length -gt 16384 -or
            [int]$file.UnixFileMode -ne 384 -or $file.UnixStat.UserId -ne [int](& id -u)) {
            throw 'Use the original private enrollment file (0600).'
        }
        $saved = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json -AsHashtable -DateKind String
        $request = Read-PilotIntent $path $saved.binding $saved.request.operator_username
        foreach ($key in $target.Keys) {
            if ($saved.binding[$key] -cne $target[$key]) { throw 'Enrollment belongs to another deployment.' }
        }
        if ($pin -cnotmatch '\A[a-f0-9]{40}\z' -or $request.source_commit -cne $pin -or
            $request.operator_username -cnotmatch "\Aentra-$($target.TenantId)-([0-9a-f-]{36})\z") {
            throw 'Use the original enrollment directory and Zentral revision for recovery.'
        }
        [guid]::ParseExact($Matches[1],'D')
    } $binding $intent $revision
    $new = (Read-Host 'Fresh replacement environment name').Trim()
    if ($new -cnotmatch '\A[a-z0-9][a-z0-9-]{1,31}\z' -or $new -eq $EnvironmentName) { throw 'Choose a fresh name for the replacement.' }
    & "$PSScriptRoot/Start.ps1" -ReplacementName $new -SubscriptionId $binding.SubscriptionId -RecoveryFile $context.PolicyFile -OriginalOperatorId $operator -WhatIf:$WhatIfPreference
    return
}

$access = @{}
if ($Action -in 'Check','Maintain') {
    if (!$Mode) {
        $Mode = if (Test-Path -LiteralPath (Join-Path $PrivateDirectory 'export.mobileconfig.intent.json')) { 'Combined' } else { 'Dashboard' }
    }
    $source = $context.SourceCidr
    if (!$source) { $source = (Read-Host 'Original public IPv4 followed by /32').Trim() }
    if ($source -cnotmatch '\A([0-9]{1,3}\.){3}[0-9]{1,3}/32\z') { throw 'Use the original IPv4 /32.' }
    $access.SourceCidr = $source
    if ($Mode -ne 'Dashboard') { $access.Portal = $Mode -eq 'Combined' }
}

$device = @{}
if ($Action -in 'Backup','Enroll' -or $Mode -ne 'Dashboard') {
    $operator = Get-SantaZentralOperator $vm $binding
    $device = @{ Account=$operator.Account; OperatorObjectId=$operator.OperatorObjectId; PrivateDirectory=$PrivateDirectory }
}
switch ($Action) {
    Check { & "$PSScriptRoot/Status.ps1" @lab @device @access }
    Maintain {
        $task = if ($Mode -eq 'Dashboard') { 'MaintainPortal' } else { 'MaintainSync' }
        & $server @lab @device @access -Action $task -ExpectedVmInstanceId $instance
    }
    Backup { & $server @lab @device -Action Backup -ExpectedVmInstanceId $instance }
    Enroll {
        if (![IO.Path]::IsPathFullyQualified($PrivateDirectory)) { throw 'Use an absolute enrollment directory.' }
        if (![IO.Directory]::Exists($PrivateDirectory)) {
            if (!$PSCmdlet.ShouldProcess($PrivateDirectory,'Create private enrollment directory')) { return }
            $null = [IO.Directory]::CreateDirectory($PrivateDirectory,[IO.UnixFileMode]448)
        }
        $serial = Read-Host 'Mac serial number'
        $uuid = Read-Host 'Mac hardware UUID'
        & $server @lab @device -Action Enroll -Serial $serial -HardwareUuid $uuid -ExpectedVmInstanceId $instance
    }
}
