#Requires -Version 7.6
<#
.SYNOPSIS
Create or retire one disposable Zentral operator registration. Uses an existing
delegated Graph session. never grants tenant-wide consent or adopts another app.
#>
[CmdletBinding(SupportsShouldProcess,ConfirmImpact='High')]
param(
    [Parameter(Mandatory)][ValidateSet('Register','Remove','Federate','AddReadOnlyGroup')][string]$Action,
    [Parameter(Mandatory)][string]$EnvironmentName,
    [Parameter(Mandatory)][guid]$SubscriptionId,
    [Parameter(Mandatory)][guid]$TenantId,
    [Parameter(Mandatory)][guid]$OperatorObjectId,
    [Parameter(Mandatory)][ValidateNotNullOrWhiteSpace()][string]$ExpectedAccount,
    [switch]$ManagedSignIn, [switch]$AdminGroup, [switch]$ReadOnlyGroup, [guid]$VmInstanceId
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($IsWindows -or $TenantId -eq [guid]::Empty -or $OperatorObjectId -eq [guid]::Empty) {
    throw 'Use a POSIX workstation and specify the tenant and assigned user object IDs.'
}
$plan = & "$PSScriptRoot/Invoke-SantaZentralServer.ps1" -EnvironmentName $EnvironmentName -SubscriptionId $SubscriptionId
if (($ManagedSignIn -and $Action -ne 'Register') -or ($Action -eq 'Federate' -and (!$VmInstanceId -or $VmInstanceId -eq [guid]::Empty))) {
    throw 'Use ManagedSignIn for registration and the immutable VM instance for federation.'
}
$group = "rg-azd-santa-vm-$EnvironmentName"
$root = "/subscriptions/$SubscriptionId/resourceGroups/$group/providers"
$identityId = "$root/Microsoft.ManagedIdentity/userAssignedIdentities/id-santa-operator"
$name = "Santa Zentral $EnvironmentName"
$directory = Join-Path $HOME '.config/azd-santa'
$settings = Join-Path $directory "$EnvironmentName.entra"
$record = "$settings.json"
$graph = '00000003-0000-0000-c000-000000000000'
$target = "$name in $TenantId for user $OperatorObjectId at $($plan.CallbackUri)"

function Assert-Session {
    $context = Get-MgContext -ErrorAction Stop
    $policy = Get-MgRequestContext -ErrorAction Stop
    if ($context.TenantId -ne "$TenantId" -or $context.Account -ne $ExpectedAccount -or
        $context.Environment -cne 'Global' -or $context.AuthType -cne 'Delegated' -or
        $policy.MaxRetry -ne 0 -or $policy.ClientTimeout -ne [TimeSpan]::FromSeconds(30)) {
        throw 'Check the selected Graph tenant, account and request settings in the Zentral quickstart.'
    }
    $required = 'Application.ReadWrite.All','AppRoleAssignment.ReadWrite.All','DelegatedPermissionGrant.ReadWrite.All'
    $required += 'Group.ReadWrite.All'
    foreach ($permission in $required) {
        if ($permission -cnotin $context.Scopes) { throw "Missing setup permission $permission. Use manual registration instead." }
    }
}

function Send-DirectoryRequest($Method,$Path,$Payload) {
    Assert-Session
    $params = @{Method=$Method; Uri="/v1.0/$Path"; OutputType='PSObject'; ErrorAction='Stop'
        Verbose=$false; Debug=$false; InformationAction='SilentlyContinue'; WarningAction='SilentlyContinue'}
    if ($Payload) {
        $params.Body = ConvertTo-Json $Payload -Depth 10 -Compress
        $params.ContentType = 'application/json'
    }
    try { Invoke-MgGraphRequest @params }
    catch { throw "Graph $Method failed or outcome unknown at $Path. Inspect $record and Entra before continuing. Do not replay writes." }
}

function Write-PrivateFile([string]$Path,[string]$Text) {
    $options = [IO.FileStreamOptions]@{Mode='CreateNew'; Access='Write'; Share='None'; UnixCreateMode=384}
    $stream = [IO.File]::Open($Path,$options)
    try { $stream.Write([Text.Encoding]::UTF8.GetBytes($Text)) } finally { $stream.Dispose() }
}

function Require-Id([string]$Value) {
    if ($Value -cnotmatch '\A[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}\z' -or [guid]$Value -eq [guid]::Empty) {
        throw 'Invalid directory object ID. Inspect the registration.'
    }
    $Value
}

function Assert-Grant($Grant,$Principal,$Resource,$UserId) {
    if ($Grant.clientId -ne $Principal -or $Grant.principalId -ne "$UserId" -or
        $Grant.resourceId -ne $Resource -or $Grant.consentType -cne 'Principal' -or
        (($Grant.scope -split ' ' | Sort-Object) -join ' ') -cne 'openid profile' -or
        $Grant.id -cnotmatch '\A[A-Za-z0-9_-]{1,256}={0,2}\z') { throw 'Unexpected operator consent. Inspect Entra.' }
}

function New-RoleGroup($Label, $Role) {
    $tag = "azd-santa-$Role"
    $group = Send-DirectoryRequest POST groups @{
        displayName="$name $Label"; description=$tag; mailEnabled=$false; securityEnabled=$true; mailNickname=$tag
    }
    $id = Require-Id $group.id
    Write-Host "Created $name $Label ($id). Keep it empty until setup succeeds."
    $mapped = Send-DirectoryRequest POST "groups/$id/appRoleAssignments" @{
        principalId=$id; resourceId=$state.principal; appRoleId=$Role
    }
    if ($mapped.principalType -cne 'Group' -or $mapped.principalId -ne $id -or
        $mapped.appRoleId -ne $Role -or $mapped.resourceId -ne $state.principal) { throw 'Unexpected group assignment.' }
    return $id
}

$readerFile = "$record.readonly"
if ($ReadOnlyGroup -and $Action -ne 'Register') { throw 'Use AddReadOnlyGroup after registration.' }
$operation = switch ($Action) {
    Register { "Register operator with single-user consent and Administrators group. Include Read Only group: $ReadOnlyGroup" }
    Remove { 'Remove the app, single-user consent and recorded empty groups' }
    Federate { 'Federate the registered app with the VM identity' }
    AddReadOnlyGroup { 'Create and assign an empty Read Only group' }
}
if (!$PSCmdlet.ShouldProcess($target,$operation)) { return }
Assert-Session
foreach ($folder in @([IO.DirectoryInfo]$directory, [IO.DirectoryInfo](Split-Path $directory), [IO.DirectoryInfo]$HOME)) {
    if ($folder.LinkTarget -or (Test-Path -LiteralPath (Join-Path $folder.FullName '.git'))) { throw 'Use a private configuration folder outside Git without links.' }
}
if ($Action -eq 'Register') { $null = [IO.Directory]::CreateDirectory($directory,[IO.UnixFileMode]448) }
$owner = & id -u
$dir = Get-Item -LiteralPath $directory -Force
if ($dir.UnixStat.UserId -ne [int]$owner -or [int]$dir.UnixFileMode -ne 448) { throw "Use owner-only permissions (0700) on $directory." }
if ($Action -eq 'Register' -and ([IO.Path]::Exists($readerFile) -or [IO.Path]::Exists($settings) -or [IO.Path]::Exists($record) -or [IO.Path]::Exists("$record.complete"))) {
    throw "Registration files exist. Inspect $record instead of creating another app."
}
$resource = Send-DirectoryRequest GET "servicePrincipals(appId='$graph')?`$select=id,appId,oauth2PermissionScopes"
$resourceId = Require-Id $resource.id
if ($resource.appId -ne $graph) { throw 'Wrong Graph resource.' }

if ($Action -eq 'Register') {
    $scopes = foreach ($scope in 'openid','profile') {
        $match = @($resource.oauth2PermissionScopes | Where-Object { $_.value -ceq $scope -and $_.isEnabled })
        if ($match.Count -ne 1) { throw "Cannot resolve $scope." }
        @{ id=(Require-Id $match[0].id); type='Scope' }
    }
    $role = [guid]::NewGuid().ToString()
    $marker = "azd-santa-$role"
    $state = @{tenant="$TenantId"; subscription="$SubscriptionId"; operator="$OperatorObjectId"; role=$role; readerRole=[guid]::NewGuid().ToString(); callback=$plan.CallbackUri}
    Write-PrivateFile $record ($state | ConvertTo-Json)
    Write-Host "Creating $name with marker $marker. Recovery details in $record."
    $manifest = @{
        displayName=$name; signInAudience='AzureADMyOrg'; tags=@($marker); web=@{redirectUris=@($plan.CallbackUri)}
        requiredResourceAccess=@(@{resourceAppId=$graph; resourceAccess=@($scopes)})
        appRoles=@(@{allowedMemberTypes=@('User'); description='Manage the Santa pilot'; displayName='Santa Operator'
            id=$role; isEnabled=$true; value='Santa.Operator'},
            @{allowedMemberTypes=@('User'); description='View Santa configuration, rules and targets'; displayName='Santa Read Only'
              id=$state.readerRole; isEnabled=$true; value='Santa.ReadOnly'})
    }
    $manifest.groupMembershipClaims = 'ApplicationGroup'
    $app = Send-DirectoryRequest POST applications $manifest
    $state.application = Require-Id $app.id
    $state.client = Require-Id $app.appId
    Write-Host "Registered application $($state.application)."
    $sp = Send-DirectoryRequest POST servicePrincipals @{appId=$state.client; appRoleAssignmentRequired=$true; tags=@($marker)}
    $state.principal = Require-Id $sp.id
    if ($sp.appId -ne $state.client -or !$sp.appRoleAssignmentRequired) { throw 'Enterprise app assignment is not enforced.' }
    $assignment = Send-DirectoryRequest POST "users/$OperatorObjectId/appRoleAssignments" @{
        principalId="$OperatorObjectId"; resourceId=$state.principal; appRoleId=$role
    }
    if ($assignment.principalType -cne 'User' -or $assignment.principalId -ne "$OperatorObjectId" -or
        $assignment.resourceId -ne $state.principal -or $assignment.appRoleId -ne $role) { throw 'Unexpected operator assignment.' }
    $grant = Send-DirectoryRequest POST oauth2PermissionGrants @{
        clientId=$state.principal; consentType='Principal'; principalId="$OperatorObjectId"; resourceId=$resourceId; scope='openid profile'
    }
    Assert-Grant $grant $state.principal $resourceId $OperatorObjectId
    $state.grant = $grant.id
    $confirmed = Send-DirectoryRequest GET "oauth2PermissionGrants/$($state.grant)"
    Assert-Grant $confirmed $state.principal $resourceId $OperatorObjectId
    if ($confirmed.id -cne $state.grant) { throw 'Operator consent readback mismatch.' }
    if ($app.groupMembershipClaims -cne 'ApplicationGroup') { throw 'Missing assigned group claims.' }
    $state.adminGroup = New-RoleGroup 'Administrators' $role
    if ($ReadOnlyGroup) {
        $reader = New-RoleGroup 'Read Only' $state.readerRole
        Write-PrivateFile $readerFile $reader
    }
    if ($ManagedSignIn) {
        $state.managedIdentity = $identityId
        $credential = "AZD_SANTA_ENTRA_MANAGED_IDENTITY_ID=$identityId"
    } else {
        $password = Send-DirectoryRequest POST "applications/$($state.application)/addPassword" @{
            passwordCredential=@{displayName=$marker; endDateTime=[datetime]::UtcNow.AddDays(1).ToString('o')}
        }
        $state.key = Require-Id $password.keyId
        if ($password.secretText -cnotmatch '\A[A-Za-z0-9_.~-]{1,512}\z') { throw 'Credential format unsupported. Retire the registration.' }
        $credential = "AZD_SANTA_ENTRA_CLIENT_SECRET=$($password.secretText)"
    }
    $content = "AZD_SANTA_ENTRA_TENANT_ID=$TenantId`nAZD_SANTA_ENTRA_CLIENT_ID=$($state.client)`nAZD_SANTA_ENTRA_OPERATOR_OBJECT_ID=$OperatorObjectId`n$credential`n"
    $content += "AZD_SANTA_ENTRA_ADMIN_GROUP_ID=$($state.adminGroup)`n"
    $state.settingsHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($content)))
    Write-PrivateFile "$record.complete" ($state | ConvertTo-Json)
    Write-PrivateFile $settings $content
    return [pscustomobject]@{ClientId=$state.client; OperatorObjectId="$OperatorObjectId"; CallbackUri=$plan.CallbackUri; Consent='Principal'}
}

foreach ($path in $record,"$record.complete",$settings) {
    $item = Get-Item -LiteralPath $path -Force
    if ($item.LinkTarget -or $item.UnixStat.UserId -ne [int]$owner -or [int]$item.UnixFileMode -ne 384 -or $item.Length -gt 4096) {
        throw 'Unsafe registration files. Inspect manually.'
    }
}
$state = Get-Content -LiteralPath "$record.complete" -Raw | ConvertFrom-Json
$intent = Get-Content -LiteralPath $record -Raw | ConvertFrom-Json
foreach ($field in 'tenant','subscription','operator','callback','role') {
    if ($intent.$field -cne $state.$field) { throw 'Registration intent changed.' }
}
if ($state.tenant -ne "$TenantId" -or $state.subscription -ne "$SubscriptionId" -or $state.operator -ne "$OperatorObjectId" -or
    $state.callback -cne $plan.CallbackUri -or $state.settingsHash -cne (Get-FileHash -LiteralPath $settings).Hash) { throw 'Registration target changed.' }
$managed = $null -ne $state.PSObject.Properties['managedIdentity']
if ($managed -and $state.managedIdentity -cne $identityId) { throw 'Unexpected managed identity.' }
if (!$managed) { $null = Require-Id $state.key }
foreach ($field in 'role','application','client','principal') { $null = Require-Id $state.$field }
if ($state.grant -cnotmatch '\A[A-Za-z0-9_-]{1,256}={0,2}\z') { throw 'Invalid grant ID.' }
$hasAdmin = $null -ne $state.PSObject.Properties['adminGroup']
$twoRoles = $null -ne $state.PSObject.Properties['readerRole']
if ($twoRoles) {
    $null = Require-Id $state.readerRole
    if (!$hasAdmin -or $state.readerRole -cne $intent.readerRole -or $state.role -eq $state.readerRole) { throw 'Unexpected role IDs.' }
} elseif ($Action -eq 'AddReadOnlyGroup' -or [IO.Path]::Exists($readerFile)) {
    throw 'This earlier registration lacks the read-only role. Use a new guided deployment.'
}
$marker = "azd-santa-$($state.role)"
$app = Send-DirectoryRequest GET "applications/$($state.application)"
$sp = Send-DirectoryRequest GET "servicePrincipals/$($state.principal)"
$grant = Send-DirectoryRequest GET "oauth2PermissionGrants/$($state.grant)"
Assert-Grant $grant $state.principal $resourceId $OperatorObjectId
if ($grant.id -cne $state.grant -or $app.id -ne $state.application -or $app.appId -ne $state.client -or
    $app.displayName -cne $name -or $app.signInAudience -cne 'AzureADMyOrg' -or $marker -cnotin $app.tags -or
    $app.web.redirectUris.Count -ne 1 -or $app.web.redirectUris[0] -cne $state.callback -or
    $app.appRoles.Count -ne (1 + [int]$twoRoles) -or
    @($app.appRoles | Where-Object { $_.id -eq $state.role -and $_.value -ceq 'Santa.Operator' -and $_.isEnabled }).Count -ne 1 -or
    ($twoRoles -and @($app.appRoles | Where-Object { $_.id -eq $state.readerRole -and $_.value -ceq 'Santa.ReadOnly' -and $_.isEnabled }).Count -ne 1) -or
    ($managed -and ($app.passwordCredentials.Count -or $app.keyCredentials.Count)) -or
    (!$managed -and ($app.passwordCredentials.Count -ne 1 -or $app.passwordCredentials[0].keyId -ne $state.key)) -or
    $sp.id -ne $state.principal -or $sp.appId -ne $state.client -or $marker -cnotin $sp.tags -or !$sp.appRoleAssignmentRequired) {
    throw 'Registration has drifted. No removal submitted.'
}
$assignments = Send-DirectoryRequest GET "servicePrincipals/$($state.principal)/appRoleAssignedTo"
$roles = @{"$OperatorObjectId"=$state.role}
$groups = @{}
if ($hasAdmin) {
    $admin = Require-Id $state.adminGroup
    if ("AZD_SANTA_ENTRA_ADMIN_GROUP_ID=$admin" -cnotin (Get-Content -LiteralPath $settings)) { throw 'Administrator binding changed.' }
    $groups.Add($admin, 'Administrators')
    $roles.Add($admin, $state.role)
}
$hasReader = [IO.Path]::Exists($readerFile)
if ($hasReader) {
    $item = Get-Item -LiteralPath $readerFile -Force
    if ($item.LinkTarget -or $item.UnixStat.UserId -ne [int]$owner -or [int]$item.UnixFileMode -ne 384 -or $item.Length -ne 36) {
        throw 'Check the saved read-only registration before continuing.'
    }
    $reader = Require-Id (Get-Content -LiteralPath $readerFile -Raw)
    $groups.Add($reader, 'Read Only')
    $roles.Add($reader, $state.readerRole)
}
foreach ($gid in $groups.Keys) {
    $groupName = "$name $($groups[$gid])"
    $group = Send-DirectoryRequest GET "groups/$gid"
    if ($group.id -ne $gid -or $group.displayName -cne $groupName -or $group.description -cne "azd-santa-$($roles[$gid])" -or
        $group.securityEnabled -ne $true -or $group.mailEnabled -ne $false -or $group.groupTypes.Count -or
        $app.groupMembershipClaims -cne 'ApplicationGroup') {
        throw 'Role group differs from registration.'
    }
    if ($Action -eq 'Remove') {
        $people = Send-DirectoryRequest GET "groups/$gid/members?`$select=id&`$top=1"
        $apps = Send-DirectoryRequest GET "groups/$gid/appRoleAssignments"
        if ($people.value.Count -or $people.PSObject.Properties['@odata.nextLink'] -or
            $apps.PSObject.Properties['@odata.nextLink'] -or $apps.value.Count -ne 1 -or
            $apps.value[0].resourceId -ne $state.principal -or $apps.value[0].appRoleId -ne $roles[$gid]) {
            throw 'Remove members and check group assignments before retiring this registration.'
        }
    }
}
# Personal consent can add a default user assignment alongside the group roles.
# Verify it against the same application's grants without granting or deleting any role.
if ($assignments.PSObject.Properties['@odata.nextLink']) {
    throw 'Operator assignment changed. No removal submitted.'
}
if ($twoRoles -and $Action -in 'Remove','AddReadOnlyGroup' -and $assignments.value.Count -gt $roles.Count) {
    $grants = Send-DirectoryRequest GET "oauth2PermissionGrants?`$filter=clientId eq '$($state.principal)'"
    if ($grants.PSObject.Properties['@odata.nextLink']) { throw 'Incomplete consent list. Inspect Entra.' }
    foreach ($entry in $assignments.value) {
        if ($entry.appRoleId -ne [guid]::Empty.ToString()) { continue }
        $person = Require-Id $entry.principalId
        $personal = @($grants.value | Where-Object { $_.principalId -eq $person })
        if ($roles.ContainsKey($person) -or $entry.principalType -cne 'User' -or
            $entry.resourceId -ne $state.principal -or $personal.Count -ne 1) {
            throw 'Unexpected default assignment. Inspect Entra.'
        }
        Assert-Grant $personal[0] $state.principal $resourceId $person
        $roles.Add($person, [guid]::Empty.ToString())
    }
}
if ($assignments.value.Count -ne $roles.Count) {
    throw 'Operator assignment changed. No removal submitted.'
}
foreach ($member in $roles.Keys) {
    $kind = if (!$groups.ContainsKey($member)) { 'User' } else { 'Group' }
    if (@($assignments.value | Where-Object {
        $_.principalId -eq $member -and $_.principalType -ceq $kind -and
        $_.appRoleId -eq $roles[$member] -and $_.resourceId -eq $state.principal
    }).Count -ne 1) { throw 'Operator assignment changed. No removal submitted.' }
}
if ($Action -eq 'AddReadOnlyGroup') {
    if ($hasReader) { Write-Host 'Read Only group already assigned.'; return }
    # Reserve before the first write. An interrupted Graph request must be inspected before retry.
    Write-PrivateFile $readerFile 'pending'
    $reader = New-RoleGroup 'Read Only' $state.readerRole
    [IO.File]::WriteAllText($readerFile, $reader)
    return
}
$trust = "applications/$($state.application)/federatedIdentityCredentials"
if ($Action -eq 'Federate') {
    if (!$managed) { throw 'Expected a managed registration.' }
    $vmId = "$root/Microsoft.Compute/virtualMachines/vm-santa-lab"
    $vm = & az vm show --ids $vmId --only-show-errors --output json | ConvertFrom-Json -AsHashtable
    if ($LASTEXITCODE -or $vm.id -ine $vmId -or $vm.vmId -ine "$VmInstanceId" -or
        $vm.tags.'azd-env-name' -cne $EnvironmentName -or $vm.tags.'azd-solution' -cne 'azd-santa' -or
        $vm.identity.userAssignedIdentities.Count -ne 1 -or !$vm.identity.userAssignedIdentities.Contains($identityId)) {
        throw 'VM identity does not match the selected installation.'
    }
    $identity = & az identity show --ids $identityId --only-show-errors --output json | ConvertFrom-Json -AsHashtable
    if ($LASTEXITCODE -or $identity.id -ine $identityId -or $identity.tenantId -ine "$TenantId" -or
        $identity.tags.'azd-env-name' -cne $EnvironmentName -or $identity.tags.'azd-solution' -cne 'azd-santa' -or
        $identity.principalId -ine $vm.identity.userAssignedIdentities[$identityId].principalId) { throw 'Identity attachment changed.' }
    $subject = Require-Id $identity.principalId
    $issuer = "https://login.microsoftonline.com/$TenantId/v2.0"
    $existing = Send-DirectoryRequest GET $trust
    if ($existing.value.Count -or $existing.PSObject.Properties['@odata.nextLink']) { throw 'Inspect existing federation. No write submitted.' }
    $new = Send-DirectoryRequest POST $trust @{
        name=$marker; issuer=$issuer; subject=$subject; audiences=@('api://AzureADTokenExchange')
    }
    $id = Require-Id $new.id
    $check = Send-DirectoryRequest GET "$trust/$id"
    if ($check.id -cne $id -or $check.name -cne $marker -or $check.subject -cne $subject -or
        $check.issuer -cne $issuer -or $check.audiences.Count -ne 1 -or $check.audiences[0] -cne 'api://AzureADTokenExchange') {
        throw 'Federation unconfirmed. Inspect Entra before continuing.'
    }
    Write-Host 'Verified the operator application trust for the selected VM identity.'
    return
}
if (!$managed) { $null = Send-DirectoryRequest POST "applications/$($state.application)/removePassword" @{keyId=$state.key} }
$null = Send-DirectoryRequest DELETE "oauth2PermissionGrants/$($state.grant)"
foreach ($gid in $groups.Keys) { $null = Send-DirectoryRequest DELETE "groups/$gid" }
$null = Send-DirectoryRequest DELETE "servicePrincipals/$($state.principal)"
$null = Send-DirectoryRequest DELETE "applications/$($state.application)"
if ($hasReader) { [IO.File]::Delete($readerFile) }
foreach ($path in $settings,"$record.complete",$record) { [IO.File]::Delete($path) }
Write-Host 'Entra accepted removal. Verify the disposable app and enterprise application are gone.'
