#Requires -Version 7.6
[CmdletBinding(SupportsShouldProcess,DefaultParameterSetName='Setup',PositionalBinding=$false)]
param(
    [Parameter(Mandatory,ParameterSetName='Recover')][string]$ReplacementName,
    [Parameter(Mandatory,ParameterSetName='Recover')][guid]$SubscriptionId,
    [Parameter(Mandatory,ParameterSetName='Recover')][string]$RecoveryFile,
    [Parameter(Mandatory,ParameterSetName='Recover')][guid]$OriginalOperatorId
)
$ErrorActionPreference = 'Stop'
$server = Join-Path $PSScriptRoot '../experiments/vm/Invoke-SantaZentralServer.ps1'
$recover = $PSCmdlet.ParameterSetName -eq 'Recover'
$name = if ($recover) { $ReplacementName } else { $env:AZURE_ENV_NAME }
if ($IsWindows -or (!$recover -and $env:AZURE_LOCATION -cne 'westus2')) {
    throw 'Run azd up on Linux or macOS and choose West US 2.'
}
$lab = @{ EnvironmentName=$name }
$sub = if ($recover) { $SubscriptionId } else { [guid]$env:AZURE_SUBSCRIPTION_ID }
$plan = & $server @lab -Action Plan -SubscriptionId $sub
if (Test-Path -LiteralPath (Join-Path (Split-Path $server) ".azure/$name")) {
    throw 'This server environment exists. Check its status before continuing. Use a fresh name for a replacement.'
}

# Read only the selected subscription and user. Never change the default subscription.
$account = az account show --subscription "$sub" --only-show-errors -o json | ConvertFrom-Json
if ($LASTEXITCODE -or $account.id -ne "$sub" -or $account.state -ne 'Enabled' -or
    $account.environmentName -ne 'AzureCloud' -or $account.user.type -ne 'user' -or !$account.user.name) {
    throw 'Sign in to Azure CLI with a user who can access the selected subscription.'
}
Write-Host "Subscription $($account.name) ($sub), West US 2. Setup account $($account.user.name)."
if ($recover) {
    $lookup = "$OriginalOperatorId"
} else {
    $lookup = (Read-Host "Dashboard administrator UPN [$($account.user.name)]").Trim()
    if (!$lookup) { $lookup = $account.user.name }
    if ($lookup -notmatch '\A[\w.+-]+@[\w.-]+\z') { throw 'Enter an Entra user principal name.' }
}
$user = az ad user show --subscription "$sub" --id $lookup --query "{id:id,userPrincipalName:userPrincipalName}" --only-show-errors -o json | ConvertFrom-Json
$upn = $user.userPrincipalName
if ($LASTEXITCODE -or !$upn -or !$user.id -or [guid]$user.id -eq [guid]::Empty -or
    ($recover -and [guid]$user.id -ne $OriginalOperatorId) -or (!$recover -and $upn -ine $lookup)) {
    throw 'Could not verify the selected Entra user. Check their UPN in this directory.'
}
$options = @{
    SubscriptionId=$sub; TenantId=[guid]$account.tenantId; ExpectedAccount=$account.user.name
    OperatorObjectId=[guid]$user.id; RegisterOperator=$true; SetupSignIn=$true; ManagedSignIn=$true
}
$choice = if ($recover) { '3' } else { Read-Host 'Policy [1] Fresh, [2] Fresh with hourly backup, [3] Restore latest (default 1)' }
switch ($choice) {
    { $_ -in '','1' } { $policy = 'Fresh without backup' }
    '2' { $policy = 'Fresh with separate encrypted policy storage'; $file = 'BackupKeyFile' }
    '3' { $policy = 'Restore latest policy for the original operator, Zentral revision and Mac only'; $file = 'RestoreFrom' }
    default { throw 'Choose 1, 2 or 3.' }
}
if ($choice -in '2','3') {
    $path = if ($recover) { $RecoveryFile }
            else { (Read-Host 'Absolute recovery file path in a private folder outside Git').Trim() }
    if (![IO.Path]::IsPathFullyQualified($path)) { throw 'Supply an absolute recovery file path.' }
    $options[$file] = $path
    $policy += ' with a separate policy storage role and assignment'
}
function Read-SetupChoice([string]$Question) {
    $answer = (Read-Host "$Question [y/N]").Trim()
    if ($answer -notin '','n','no','y','yes') { throw 'Answer yes or no.' }
    $answer -in 'y','yes'
}
$options.ReadOnlyGroup = Read-SetupChoice 'Create the optional empty Read Only group'
$options.KeepRunning = Read-SetupChoice 'Keep the VM running continuously instead of scheduling shutdown in two hours'
$source = (Read-Host 'Public IPv4 address of the trusted pilot network').Trim() -replace '/32$',''
$source += '/32'
$helpers = Join-Path $PSScriptRoot '../experiments/server'
& python3 -I -B -c 'import sys; sys.path.insert(0,sys.argv[1]); import held_https_readiness as h; h.public_source(sys.argv[2])' $helpers $source 2>$null
if ($LASTEXITCODE) { throw 'Check Python 3 and supply a single public IPv4 address.' }

$power = if ($options.KeepRunning) { 'continuous billing' } else { 'shutdown scheduled in two hours, disk and IP charges continue' }
$summary = @"
Deploy one billable VM ($power). $policy.
Register an app in $($account.tenantId) with managed sign-in. Grant Santa administration and openid profile consent only to $upn ($($user.id)).
Create empty Administrators group. Include empty Read Only group = $($options.ReadOnlyGroup).
Allow temporary public certificate validation, then dashboard access from $source only. No Intune changes.
"@
Write-Host "$($plan.Origin)`n$summary"
if ($WhatIfPreference) { return }
if (!(Read-SetupChoice 'Create this server and start the dashboard')) { throw 'Setup cancelled before deployment.' }
& $server @lab @options -SourceCidr $source -Action Up -Confirm:$false | Out-Null
& $server @lab -Action StartPortal -SourceCidr $source -Confirm:$false | Out-Null
Write-Host "Sign in as $upn. Follow the next steps in zentral/README.md."
Write-Host "To stop VM compute billing, run pwsh -File `"$PSScriptRoot/Manage.ps1`" $name Stop"
if ($choice -eq '3') { Write-Host "After sign-in, finish recovery with pwsh -File `"$PSScriptRoot/Manage.ps1`" $name Enroll" }
