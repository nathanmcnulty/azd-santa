#Requires -Version 7.6
[CmdletBinding(DefaultParameterSetName='Dashboard', SupportsShouldProcess)]
param(
    [Parameter(Mandatory,Position=0)]
    [ValidatePattern('\A[a-z0-9][a-z0-9-]{1,31}\z', Options='None')]
    [string]$EnvironmentName,
    [Parameter(ParameterSetName='Dashboard')]
    [Parameter(Mandatory,ParameterSetName='Device')]
    [ValidatePattern('\A([0-9]{1,3}\.){3}[0-9]{1,3}/32\z')]
    [string]$SourceCidr,
    [Parameter(Mandatory,ParameterSetName='Device')][string]$PrivateDirectory,
    [Parameter(Mandatory,ParameterSetName='Device')][string]$Account,
    [Parameter(Mandatory,ParameterSetName='Device')][guid]$OperatorObjectId,
    [Parameter(ParameterSetName='Device')][switch]$Portal
)
$ErrorActionPreference = 'Stop'
$vm = Join-Path $PSScriptRoot '../experiments/vm'
$server = Join-Path $vm 'Invoke-SantaZentralServer.ps1'
$power = & "$vm/Get-SantaPrivateVmStatus.ps1" -EnvironmentName $EnvironmentName
$report = [ordered]@{
    Environment = $EnvironmentName
    Power = $power.PowerState
    Allocation = $power.Allocation
    MonthlyExampleUSD = $null
    HTTPS = 'Not checked'
    CertificateExpiryUTC = $null
    RenewalDue = $null
    BackupJob = 'Not checked'
    MacSync = 'Not checked'
    LastPreflightUTC = $null
    LastCompletedUTC = $null
    NextStep = $power.NextStep
}
if ($power.Check -cne 'verified') { return [pscustomobject]$report }

# Fixed 730-hour scenarios from experiments/vm/README.md, December 2026.
$report.MonthlyExampleUSD = switch ($power.Allocation) {
    'allocated' { 33.50d }
    'deallocated' { 6.05d }
}
if ($power.PowerState -cne 'running') {
    $report.NextStep = if ($power.Allocation -eq 'allocated') {
        'Compute is still billed. Use Stop to deallocate the VM.'
    } else { 'Use Resume when needed. Disk and IP charges continue.' }
    return [pscustomobject]$report
}
$report.NextStep = 'For service checks, supply the original network and access settings. See zentral/status.md.'
if (!$SourceCidr -or !$PSCmdlet.ShouldProcess($EnvironmentName,'Run diagnostic checks on the VM')) {
    return [pscustomobject]$report
}

$target = @{ EnvironmentName=$EnvironmentName; Confirm=$false }
$check = @{ Action='CheckPortal'; SourceCidr=$SourceCidr }
if ($PSCmdlet.ParameterSetName -eq 'Device') {
    $target.PrivateDirectory = $PrivateDirectory
    $target.Account = $Account
    $target.OperatorObjectId = $OperatorObjectId
    $check.Action = 'CheckSync'
    $check.Portal = $Portal
}
$next = @()
try {
    $health = & $server @target @check 2>$null 6>$null
    if (!$health.certificate_expires_utc -or $health.action -cne 'check' -or $health.renewal_due -isnot [bool] -or
        $health.backup -cnotin 'ready','failed','off') { throw 'Incomplete HTTPS check.' }
    $report.CertificateExpiryUTC = ([datetimeoffset]$health.certificate_expires_utc).UtcDateTime
    $report.HTTPS = 'Listener verified'
    $report.RenewalDue = $health.renewal_due
    $report.BackupJob = $health.backup
    if ($report.BackupJob -eq 'failed') { $next += 'Resolve the backup failure before renewal or retirement.' }
    elseif ($report.RenewalDue) {
        $next += if ($check.Action -eq 'CheckPortal') { 'Follow dashboard-only renewal in zentral/status.md.' }
                 else { 'Follow the MaintainSync procedure for this Mac.' }
    }
} catch {
    $report.HTTPS = $report.BackupJob = 'Unconfirmed'
    $next += 'Check the network, service mode and previous HTTPS attempt.'
}
if ($check.Action -eq 'CheckSync') {
    try {
        $mac = & $server @target -Action Status 2>$null 6>$null
        if ($mac.State -cnotin 'Started','Completed','NoCheckIn') { throw 'Incomplete Mac check.' }
        $report.MacSync = $mac.State
        $report.LastPreflightUTC = $mac.PreflightUtc
        $report.LastCompletedUTC = $mac.PostflightUtc
        $next += if ($mac.State -eq 'NoCheckIn') { 'Verify Intune delivery on the Mac.' }
                 else { 'Check the sync time against the expected interval.' }
    } catch {
        $report.MacSync = 'Unconfirmed'
        $next += 'Sign in as the enrollment operator and verify the saved device settings.'
    }
}
$report.NextStep = if ($next) { $next -join ' ' } else { 'Open the dashboard to verify sign-in.' }
[pscustomobject]$report
