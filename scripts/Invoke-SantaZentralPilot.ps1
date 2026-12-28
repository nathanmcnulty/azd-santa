#Requires -Version 7.6
[CmdletBinding(SupportsShouldProcess, ConfirmImpact='High')]
param(
    [ValidateSet('Inspect','Connect','Prepare','Apply','Observe','Restore')][string] $Action = 'Inspect',
    [Parameter(Mandatory)][guid] $TenantId,
    [Parameter(Mandatory)][ValidatePattern('\A[^@\s]+@[^@\s]+\z')][string] $ExpectedAccount,
    [Parameter(Mandatory)][ValidateNotNullOrWhiteSpace()][string] $ExpectedDeviceName,
    [Parameter(Mandatory)][string] $PrivateDirectory,
    [ValidatePattern('\A[A-Za-z0-9][A-Za-z0-9_-]{0,63}\z')][string] $EnvironmentName = 'azd-santa',
    [string] $ExpectedSyncOrigin,
    [string] $ExpectedCurrentProfileSha256
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if ($Action -in 'Prepare','Apply','Connect' -and [string]::IsNullOrWhiteSpace($ExpectedSyncOrigin)) {
    throw 'Prepare, Connect and Apply require -ExpectedSyncOrigin.'
}
if ($Action -eq 'Apply' -and $ExpectedCurrentProfileSha256 -cnotmatch '\A[a-f0-9]{64}\z') {
    throw 'Supply -ExpectedCurrentProfileSha256 from Inspect.'
}
if (-not [IO.Path]::IsPathFullyQualified($PrivateDirectory) -or $PrivateDirectory -match '^[\\/]{2}' -or
    -not [IO.Directory]::Exists($PrivateDirectory) -or
    (-not $IsWindows -and ([int][IO.File]::GetUnixFileMode($PrivateDirectory) -band 0x3f))) {
    throw 'Use an existing absolute private directory (0700 on Unix).'
}
$PrivateDirectory = [IO.Path]::GetFullPath($PrivateDirectory)
for ($dir = [IO.DirectoryInfo]::new($PrivateDirectory); $dir; $dir = $dir.Parent) {
    if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint -or $dir.FullName -eq $root -or
        (Test-Path -LiteralPath (Join-Path $dir.FullName '.git'))) {
        throw 'Use a directory outside Git without symbolic links.'
    }
}

if ($Action -eq 'Connect') {
    $common = @{TenantId=$TenantId; ExpectedAccount=$ExpectedAccount; ExpectedDeviceName=$ExpectedDeviceName
        PrivateDirectory=$PrivateDirectory}
    if ($PSBoundParameters.ContainsKey('EnvironmentName')) { $common.EnvironmentName=$EnvironmentName }
    $preview = & $PSCommandPath @common -Action Inspect
    $destination = "$ExpectedDeviceName in $TenantId via group $($preview.target.groupName) to $ExpectedSyncOrigin"
    if (!$PSCmdlet.ShouldProcess($destination,'Prepare and apply one reversible Santa Monitor profile')) { return }
    if (![IO.Path]::Exists((Join-Path $PrivateDirectory 'qualification.json'))) {
        $null = & $PSCommandPath @common -Action Prepare -ExpectedSyncOrigin $ExpectedSyncOrigin -Confirm:$false
    }
    & $PSCommandPath @common -Action Apply -ExpectedSyncOrigin $ExpectedSyncOrigin `
        -ExpectedCurrentProfileSha256 $preview.currentProfileSha256 -Confirm:$false
    return
}

function Read-PilotFile($Path, $Schema) {
    $json = Get-Content -LiteralPath $Path -Raw
    if (-not (Test-Json -Json $json -SchemaFile (Join-Path $root "schemas/$Schema.schema.json"))) {
        throw 'Invalid pilot file.'
    }
    $json | ConvertFrom-Json -DateKind String
}

$prefix = if ($PSBoundParameters.ContainsKey('EnvironmentName')) { 'santa-' } else { '' }
$folder = Join-Path $root ".azure/$EnvironmentName"
$receiptPath = Join-Path $folder "${prefix}intune-profiles-receipt.json"
$receipt = Read-PilotFile $receiptPath 'intune-profile-receipt'
$status = Read-PilotFile (Join-Path $folder "${prefix}intune-profile-status.json") 'intune-profile-status'
$release = (Get-Content -LiteralPath (Join-Path $root 'package/santa.lock.json') -Raw | ConvertFrom-Json).release.tag
$group = $status.pilotGroup
$device = $status.pilotDevice
foreach ($file in $status,$receipt) {
    if ($file.tenantId -ine $TenantId.ToString() -or $file.account -isnot [string] -or $file.account -ine $ExpectedAccount -or
        $file.release -cne $release -or $file.pilotGroup.id -ine $group.id -or $file.pilotGroup.displayName -cne $group.displayName -or
        $file.pilotGroup.memberId -isnot [string] -or $file.pilotGroup.memberId -ine $device.entraObjectId) {
        throw 'Pilot identity or release mismatch.'
    }
}
if (-not $status.summary.assignmentProven -or -not $status.summary.pilotDeviceBound -or
    $receipt.pilotGroup.staged -or ($receipt.pilotGroup.operatingSystem -and $receipt.pilotGroup.operatingSystem -notin "macOS","MacMDM") -or
    $device.deviceName -cne $ExpectedDeviceName -or $receipt.pilotGroup.memberDisplayName -isnot [string] -or
    $receipt.pilotGroup.memberDisplayName -cne $ExpectedDeviceName -or [string]::IsNullOrWhiteSpace($device.serialNumber)) {
    throw 'The saved pilot does not identify the expected Mac.'
}
$ids = @($status.tenantId,$group.id,$device.entraObjectId,$device.aadDeviceId,$device.managedDeviceId) + $status.profiles.objectId
foreach ($id in $ids) {
    if ($id -ine ([guid]$id).ToString() -or [guid]$id -eq [guid]::Empty) { throw 'Invalid pilot identifier.' }
}
if (@($ids | Sort-Object -Unique).Count -ne $ids.Count -or @($receipt.profiles.id | Sort-Object -Unique).Count -ne 5) {
    throw 'Duplicate pilot identifier.'
}
foreach ($owned in $receipt.profiles) {
    $matchesById = @($status.profiles | Where-Object id -CEQ $owned.id)
    $profile = $matchesById[0]
    if ($matchesById.Count -ne 1 -or $profile.objectId -ine $owned.objectId -or $profile.displayName -cne $owned.displayName -or
        $owned.assignmentGroupId -ine $group.id -or -not $profile.assignment.exactPilotOnly -or
        $profile.assignment.groupIds.Count -ne 1 -or $profile.assignment.groupIds[0] -ine $group.id) {
        throw 'Profile ownership or assignment mismatch.'
    }
    if ($owned.id -ceq 'configuration') { $configurationId = $owned.objectId }
}

$target = @{
    ExpectedTenantId = $TenantId.ToString(); ExpectedGroupId = $group.id
    ExpectedConfigurationObjectId = $configurationId; OwnedReceiptPath = $receiptPath
}
if ($Action -in 'Prepare','Apply') {
    $target.ProviderProfilePath = Join-Path $PrivateDirectory 'export.mobileconfig'
    $target.ReviewEvidencePath = Join-Path $PrivateDirectory 'review.txt'
    $target.QualificationPath = Join-Path $PrivateDirectory 'qualification.json'
    $target.ExpectedSyncOrigin = $ExpectedSyncOrigin
}
if ($Action -eq 'Prepare') {
    if ($PSCmdlet.ShouldProcess($target.QualificationPath, 'Prepare offline Zentral qualification')) {
        $plan = & "$PSScriptRoot/Get-SantaProviderProfilePlan.ps1" @target -EnablePlanning -PrepareZentralReview | ConvertFrom-Json
        $plan | Select-Object state,clientVersion,providerRevision,publicationAllowed
    }
    return
}
if ($Action -in 'Apply','Restore' -and -not $PSCmdlet.ShouldProcess("$ExpectedDeviceName ($configurationId) in $TenantId", "$Action Santa configuration")) { return }
if ($Action -eq 'Apply') {
    $target.RequireUnsynced = $true
    $target.ExpectedCurrentProfileSha256 = $ExpectedCurrentProfileSha256
}
if ($Action -ne 'Inspect') { $target.CheckpointPath = Join-Path $PrivateDirectory 'change.json' }
& "$PSScriptRoot/Invoke-SantaIntuneSyncProfile.ps1" @target -Action $Action -ExpectedAccount $ExpectedAccount `
    -ExpectedGroupDisplayName $group.displayName -ExpectedDeviceObjectId $device.entraObjectId `
    -ExpectedDeviceId $device.aadDeviceId -ExpectedDeviceName $ExpectedDeviceName
