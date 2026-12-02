#Requires -Version 7.6
[CmdletBinding()]
param(
    [ValidateSet('Disabled', 'ApplySource', 'ApplyVerifier', 'Observe')]
    [string]$Action = 'Disabled',
    [guid]$TenantId,
    [guid]$SubscriptionId,
    [ValidatePattern('^[a-z0-9-]{2,32}$')][string]$SourceEnvironment,
    [guid]$SourceVmInstanceId,
    [string]$SourceAttemptDirectory,
    [ValidatePattern('^[a-z0-9-]{2,32}$')][string]$VerifierEnvironment,
    [guid]$VerifierVmInstanceId,
    [string]$VerifierAttemptDirectory,
    [ValidatePattern('^[a-z0-9]{2,32}$')][string]$Location,
    [string]$BackupResourceGroupName,
    [ValidatePattern('^[a-z0-9]{3,24}$')][string]$BackupStoreName,
    [guid]$OwnershipId,
    [string]$Python = 'python'
)

$ErrorActionPreference = 'Stop'
if ($Action -eq 'Disabled') {
    return [pscustomobject]@{ state = 'disabled'; selection = $null }
}

if ($null -eq $TenantId -or $TenantId -eq [guid]::Empty -or
    $null -eq $SubscriptionId -or $SubscriptionId -eq [guid]::Empty -or
    $null -eq $SourceVmInstanceId -or $SourceVmInstanceId -eq [guid]::Empty -or
    $null -eq $VerifierVmInstanceId -or $VerifierVmInstanceId -eq [guid]::Empty -or
    -not $SourceEnvironment -or -not $VerifierEnvironment -or $SourceEnvironment -ieq $VerifierEnvironment -or
    $SourceVmInstanceId -eq $VerifierVmInstanceId) {
    throw 'Specify a tenant, subscription and two distinct environments and VM instances.'
}

function Resolve-AttemptPath([string]$Path) {
    if (-not [IO.Path]::IsPathFullyQualified($Path)) {
        throw 'Specify an absolute local attempt directory for each target.'
    }
    $full = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($Path))
    if (-not [IO.Path]::GetDirectoryName($full)) {
        throw 'Specify an attempt directory below an existing trusted parent.'
    }
    return $full
}

$sourcePath = Resolve-AttemptPath $SourceAttemptDirectory
$verifierPath = Resolve-AttemptPath $VerifierAttemptDirectory
$separator = [IO.Path]::DirectorySeparatorChar
if ($sourcePath -ieq $verifierPath -or
    $sourcePath.StartsWith("$verifierPath$separator", [StringComparison]::OrdinalIgnoreCase) -or
    $verifierPath.StartsWith("$sourcePath$separator", [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Source and verifier require distinct, non-nested attempt directories.'
}

$source = @{
    TenantId = $TenantId; SubscriptionId = $SubscriptionId
    EnvironmentName = $SourceEnvironment; VmInstanceId = $SourceVmInstanceId
    AttemptDirectory = $sourcePath
}
$verifier = @{
    TenantId = $TenantId; SubscriptionId = $SubscriptionId
    EnvironmentName = $VerifierEnvironment; VmInstanceId = $VerifierVmInstanceId
    AttemptDirectory = $verifierPath
}

if ($Action -eq 'Observe' -and (-not $Location -or -not $BackupResourceGroupName -or -not $BackupStoreName -or
    $null -eq $OwnershipId -or $OwnershipId -eq [guid]::Empty)) {
    throw 'Specify the location, resource group, account and retained ownership GUID of the existing store.'
}

Import-Module (Join-Path $PSScriptRoot '../vm/PrivateStorageEndpointUpdate.psm1')
switch ($Action) {
    'ApplySource' { return Set-SantaPrivateStorageEndpoint @source -Apply }
    'ApplyVerifier' { return Set-SantaPrivateStorageEndpoint @verifier -Apply }
}

function Read-Attempt([hashtable]$Target) {
    if (-not (Test-Path -LiteralPath $Target.AttemptDirectory)) {
        return [pscustomobject]@{ state = 'not-started'; desiredStateObserved = $false }
    }
    try {
        Get-SantaPrivateStorageEndpointUpdate @Target -ReadArm
    } catch {
        [pscustomobject]@{ state = 'observation-unavailable'; desiredStateObserved = $false }
    }
}

$result = [pscustomobject]@{
    state = 'pending'
    source = Read-Attempt $source
    verifier = Read-Attempt $verifier
    selection = $null
}
if ($result.source.desiredStateObserved -eq $true -and $result.verifier.desiredStateObserved -eq $true) {
    Import-Module (Join-Path $PSScriptRoot 'BackupStoreSelection.psm1')
    $selection = @{
        TenantId = $TenantId; SubscriptionId = $SubscriptionId; Location = $Location
        BackupResourceGroupName = $BackupResourceGroupName; BackupStoreName = $BackupStoreName
        OwnershipId = $OwnershipId; Python = $Python
        SourceEnvironment = $SourceEnvironment; SourceVmInstanceId = $SourceVmInstanceId
        VerifierEnvironment = $VerifierEnvironment; VerifierVmInstanceId = $VerifierVmInstanceId
    }
    $result.selection = Get-SantaBackupStoreSelection @selection -ReadArm
    if ($result.selection.scope -cne 'cached-arm-backup-store-selection-v1' -or $result.selection.status -cne 'selected') {
        throw 'Fresh backup-store selection did not return a selected receipt.'
    }
    $result.state = 'selected'
}
$result
