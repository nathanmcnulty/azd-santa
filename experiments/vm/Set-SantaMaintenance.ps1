#Requires -Version 7.6
<# Install or remove an hourly Linux operator timer. No Azure credentials are saved. #>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact='High')]
param(
    [Parameter(Mandatory)][ValidatePattern('\A[a-z0-9][a-z0-9-]{1,31}\z',Options='None')][string]$EnvironmentName,
    [ValidateSet('Schedule','Remove','Run')][string]$Action='Schedule',
    [string]$PrivateDirectory, [string]$Account, [guid]$OperatorObjectId, [string]$SourceCidr,
    [guid]$ExpectedVmInstanceId, [string]$Notify, [switch]$Portal
)
$ErrorActionPreference = 'Stop'
if ($Portal -and $Action -ne 'Schedule') { throw 'Select -Portal when scheduling maintenance.' }
if (!$IsLinux) { throw 'Schedule maintenance on a Linux controller with a persistent user manager.' }
$unit = "azd-santa-maintain-$EnvironmentName"
$directory = Join-Path $HOME '.config/azd-santa'
$config = Join-Path $directory "$unit.json"
$units = Join-Path $HOME '.config/systemd/user'
$service = Join-Path $units "$unit.service"
$timer = Join-Path $units "$unit.timer"
$email = '\A[A-Za-z0-9._+][A-Za-z0-9._+-]*@[A-Za-z0-9.-]+\z'

function Test-AlertDestination($Value) {
    return $Value -is [string] -and ($Value -ceq 'journal' -or $Value -cmatch $email)
}
function Invoke-UserSystemd([string[]]$Arguments) {
    & systemctl --user @Arguments
    if ($LASTEXITCODE) { throw "Check the user service $unit." }
}
function Save-PrivateText([string]$Path,[string]$Text) {
    $options = [IO.FileStreamOptions]@{Mode='CreateNew';Access='Write';Share='None';UnixCreateMode=384}
    $file = [IO.FileStream]::new($Path,$options)
    try { $file.Write([Text.Encoding]::UTF8.GetBytes($Text)); $file.Flush($true) } finally { $file.Dispose() }
}
function Test-SafeFile([string]$Path) {
    $file = Get-Item -LiteralPath $Path -Force
    if ($file.LinkTarget -or $file.UnixStat.UserId -ne [int](& id -u) -or [int]$file.UnixFileMode -ne 384 -or
        $file.Length -gt 8192) { throw 'Unexpected maintenance file.' }
}
if ($Action -eq 'Run') {
    Test-SafeFile $config
    $saved = Get-Content -LiteralPath $config -Raw | ConvertFrom-Json -AsHashtable
    if ($saved.EnvironmentName -cne $EnvironmentName -or !(Test-AlertDestination $saved.Notify)) { throw 'Invalid maintenance settings.' }
    if (!$PSCmdlet.ShouldProcess($EnvironmentName,'Check sync, renew due TLS and alert on failure')) { return }
    try {
        if ($saved.Contains('Portal') -and $saved.Portal -isnot [bool]) { throw 'Invalid portal setting.' }
        $options = @{Portal=($saved.Portal -eq $true); EnvironmentName=$EnvironmentName; Account=$saved.Account; SourceCidr=$saved.SourceCidr
            OperatorObjectId=$saved.OperatorObjectId; PrivateDirectory=$saved.PrivateDirectory
            ExpectedVmInstanceId=$saved.ExpectedVmInstanceId}
        $result = & "$PSScriptRoot/Invoke-SantaZentralServer.ps1" @options -Action MaintainSync -Confirm:$false
        if ($result.action -cnotin 'check','renewed') { throw 'No maintenance result.' }
        "Santa maintenance succeeded for $EnvironmentName ($($result.action))."
    } catch {
        if ($saved.Notify -ceq 'journal') {
            & /usr/bin/logger -p user.err -t azd-santa -- "Santa maintenance failed for $EnvironmentName. Check the VM, Azure sign-in, device HTTPS and backups."
            if ($LASTEXITCODE) { throw 'Maintenance and local alert delivery failed.' }
            throw "Maintenance failed for $EnvironmentName. Alert submitted to the system log."
        }
        "To: $($saved.Notify)`nSubject: Santa maintenance failed for $EnvironmentName`n`nCheck the VM, Azure sign-in, device HTTPS and backups before retrying." |
            & /usr/sbin/sendmail -i -t
        if ($LASTEXITCODE) { throw 'Maintenance and alert delivery failed.' }
        throw "Maintenance failed for $EnvironmentName. Alert submitted to the local mail service."
    }
    return
}
if ($Action -eq 'Remove') {
    foreach ($file in $config,$service,$timer) { Test-SafeFile $file }
    if (!$PSCmdlet.ShouldProcess($unit,'Disable the timer and remove its three local files')) { return }
    Invoke-UserSystemd @('disable','--now',"$unit.timer")
    $state = & systemctl --user show "$unit.service" --property=ActiveState --value
    if ($LASTEXITCODE -or $state -notin 'inactive','failed') { throw 'Wait for current maintenance to finish before removing its files.' }
    foreach ($file in $config,$timer,$service) { [IO.File]::Delete($file) }
    Invoke-UserSystemd @('daemon-reload')
    return
}
if ($Account -cnotmatch $email -or !(Test-AlertDestination $Notify) -or !$OperatorObjectId -or $OperatorObjectId -eq [guid]::Empty -or
    !$ExpectedVmInstanceId -or $ExpectedVmInstanceId -eq [guid]::Empty -or ![IO.Path]::IsPathFullyQualified($PrivateDirectory) -or
    $SourceCidr -cnotmatch '\A([0-9]{1,3}\.){3}[0-9]{1,3}/32\z') { throw 'Provide the Status inputs, source /32, expected VM instance and a notification address or journal.' }
$pwsh = Join-Path $PSHOME 'pwsh'
foreach ($path in $pwsh,$PSCommandPath) {
    if ($path -cnotmatch '\A/[A-Za-z0-9_./-]+\z') { throw 'Use simple absolute paths for the scheduled command.' }
}
if (!$PSCmdlet.ShouldProcess($unit,"Check device sync hourly (portal: $($Portal.IsPresent)), temporarily admit public certificate validation when due and send failure alerts to $Notify")) { return }
if ($Notify -ceq 'journal') {
    if (!(Test-Path /usr/bin/logger -PathType Leaf) -or !(Test-Path /dev/log)) { throw 'Configure local system logging before scheduling alerts.' }
} elseif (!(Test-Path /usr/sbin/sendmail -PathType Leaf)) { throw 'Configure local sendmail before scheduling failure alerts.' }
$settings = @{Portal=$Portal.IsPresent;EnvironmentName=$EnvironmentName;Notify=$Notify;PrivateDirectory=$PrivateDirectory;Account=$Account
    OperatorObjectId=$OperatorObjectId;SourceCidr=$SourceCidr;ExpectedVmInstanceId=$ExpectedVmInstanceId}
foreach ($folder in $directory,$units) {
    $item = [IO.Directory]::CreateDirectory($folder,[IO.UnixFileMode]448)
    if ($item.LinkTarget -or ([int]$item.UnixFileMode -band 18)) { throw 'Unsafe settings directory.' }
}
foreach ($file in $config,$service,$timer) {
    if ([IO.Path]::Exists($file)) { throw 'Inspect or remove the existing schedule first.' }
}
Save-PrivateText $config ($settings | ConvertTo-Json -Compress)
Save-PrivateText $service @"
[Unit]
Description=Santa device sync maintenance
[Service]
Type=oneshot
UMask=0077
TimeoutStartSec=30min
Environment=PATH=%h/.local/bin:%h/.azd/bin:/usr/local/bin:/usr/bin:/bin
ExecStart=$pwsh -NoProfile -NonInteractive -File $PSCommandPath -Action Run -EnvironmentName $EnvironmentName -Confirm:`$`$false
"@
Save-PrivateText $timer @"
[Unit]
Description=Hourly Santa health and certificate check
[Timer]
OnCalendar=hourly
Persistent=true
RandomizedDelaySec=90
[Install]
WantedBy=timers.target
"@
Invoke-UserSystemd @('daemon-reload')
Invoke-UserSystemd @('enable','--now',"$unit.timer")
Invoke-UserSystemd @('is-active',"$unit.timer")
