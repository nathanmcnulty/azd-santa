#Requires -Version 7.6
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{40}$')][string] $MachineId,
    [Parameter(Mandatory)][string] $ExpectedMachineName,
    [Parameter(Mandatory)][string] $ExpectedTenantId,
    [Parameter(Mandatory)][string] $ExpectedAccount,
    [string] $ScriptName = 'Get-SantaHealth.sh',
    [guid] $ExpectedEntraDeviceId,
    [ValidateSet('Present','Absent')][string] $ExpectedManagedSyncState,
    [string] $ExpectedSyncOrigin,
    [ValidateScript({ $_ -cmatch '\A[a-f0-9]{64}\z' })][string] $ExpectedCredentialFingerprint,
    [DateTimeOffset] $CapturedAfterUtc,
    [ValidateScript({ $_ -cmatch '\A[a-f0-9]{64}\z' })][string] $ExpectedRuleSha256,
    [ValidatePattern('^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$')][string] $ExistingActionId,
    [switch] $Resume,
    [switch] $ReuseReceipt,
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$')][string] $EnvironmentName = 'default',
    [string] $ResultPath,
    [string] $ReceiptPath,
    [switch] $Apply,
    [ValidateRange(1,120)][int] $MaximumPolls = 60,
    [ValidateRange(0,60)][int] $PollIntervalSeconds = 10,
    [System.Net.Http.HttpClient] $HttpClient,
    [System.Net.Http.HttpClient] $ResultHttpClient
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $ResultPath) { $ResultPath = Join-Path $root ".azure/$EnvironmentName/santa-live-response-health-result.json" }
if (-not $ReceiptPath) { $ReceiptPath = "$ResultPath.action.json" }
$ReceiptPath = [IO.Path]::GetFullPath($ReceiptPath)
if ($ReceiptPath -eq [IO.Path]::GetFullPath($ResultPath)) { throw 'ReceiptPath must differ from ResultPath.' }
if ($ExpectedTenantId -notmatch '^[0-9a-fA-F-]{36}$') { throw 'ExpectedTenantId must be a tenant GUID.' }
if ($ExpectedAccount -notmatch '^[^@\s]+@[^@\s]+$') { throw 'ExpectedAccount must be the intended MDE administrator UPN.' }
if ($ExpectedMachineName -notmatch '^[A-Za-z0-9._-]{1,255}$') { throw 'ExpectedMachineName is not safe.' }
if ($ScriptName -notmatch '^[A-Za-z0-9._-]{1,128}$') { throw 'ScriptName is not safe.' }
if (($ScriptName -ieq 'Get-SantaRuleReceipt.sh') -ne [bool]$ExpectedRuleSha256) {
    throw 'ExpectedRuleSha256 is required for Get-SantaRuleReceipt.sh and is only accepted for that script.'
}
$profileExpectation = $null
if ($ExpectedManagedSyncState) {
    if ($ScriptName -cne 'Get-SantaProfileState.sh' -or $ExpectedEntraDeviceId -eq [guid]::Empty -or
        -not $PSBoundParameters.ContainsKey('CapturedAfterUtc') -or $CapturedAfterUtc -gt [DateTimeOffset]::UtcNow) {
        throw 'Managed profile evidence requires the exact diagnostic, Entra device ID and a past capture cutoff.'
    }
    if ($ExpectedManagedSyncState -eq 'Present') {
        if ($ExpectedSyncOrigin -cnotmatch '\Ahttps://[a-z0-9][a-z0-9.-]*\z' -or -not $ExpectedCredentialFingerprint) {
            throw 'Expected HTTPS origin and credential fingerprint are required.'
        }
    } elseif ($ExpectedSyncOrigin -or $ExpectedCredentialFingerprint) { throw 'Removed sync must omit origin and credential inputs.' }
    $profileExpectation = [ordered]@{
        entraDeviceId = $ExpectedEntraDeviceId.ToString('D')
        state = $ExpectedManagedSyncState.ToLowerInvariant()
        capturedAfterUtc = $CapturedAfterUtc.ToString('o')
        origin = $ExpectedSyncOrigin
        credentialFingerprint = $ExpectedCredentialFingerprint
    }
} elseif ($ExpectedSyncOrigin -or $ExpectedCredentialFingerprint -or $PSBoundParameters.ContainsKey('CapturedAfterUtc') -or
          $PSBoundParameters.ContainsKey('ExpectedEntraDeviceId')) { throw 'Select an expected managed profile state.' }
if ($Resume -and $ExistingActionId) { throw 'Use Resume for a saved ID or ExistingActionId for an independently recovered ID.' }
if ($ReuseReceipt -and ($Resume -or $ExistingActionId)) { throw 'ReuseReceipt selects the action from the deployment receipt.' }

if (-not $Apply) {
    $plan = [ordered]@{ mode = 'what-if'; machineId = $MachineId; expectedMachineName = $ExpectedMachineName; scriptName = $ScriptName; existingActionId = $ExistingActionId; resume = [bool]$Resume; reuseReceipt = [bool]$ReuseReceipt; tenantId = $ExpectedTenantId; account = $ExpectedAccount }
    if ($ExpectedRuleSha256) { $plan.expectedRuleSha256 = $ExpectedRuleSha256 }
    if ($profileExpectation) { $plan.managedProfileExpectation = $profileExpectation }
    $plan | ConvertTo-Json
    return
}
$operation = if ($ReuseReceipt) { "Start or reuse a receipt-bound Defender Live Response action for $ScriptName" }
    elseif ($Resume -or $ExistingActionId) { "Read existing Defender Live Response action for $ScriptName" }
    else { "Run Defender Live Response script $ScriptName" }
if (-not $PSCmdlet.ShouldProcess("$ExpectedMachineName ($MachineId)", $operation)) { return }

$client = $null
$ownsClient = $null -eq $HttpClient
function Invoke-DefenderJson {
    param([Parameter(Mandatory)][ValidateSet('GET','POST')][string] $Method, [Parameter(Mandatory)][string] $Uri, [object] $Body, [switch] $AllowNotFound)
    $content = if ($null -ne $Body) { [Net.Http.StringContent]::new(($Body | ConvertTo-Json -Depth 12 -Compress), [Text.Encoding]::UTF8, 'application/json') } else { $null }
    try {
        $response = if ($Method -eq 'POST') { $client.PostAsync($Uri, $content).GetAwaiter().GetResult() } else { $client.GetAsync($Uri).GetAwaiter().GetResult() }
        $text = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        if ($AllowNotFound -and [int]$response.StatusCode -eq 404) { return $null }
        if (-not $response.IsSuccessStatusCode) { throw "Defender API $Method failed with HTTP $([int]$response.StatusCode)." }
        if ([string]::IsNullOrWhiteSpace($text)) { return $null }
        try { return $text | ConvertFrom-Json } catch { throw 'Defender API returned unreadable JSON; response content is redacted.' }
    } finally {
        if ($content) { $content.Dispose() }
        if ($response) { $response.Dispose() }
    }
}

function Test-SelectedManagedProfileOutput {
    param([string]$Output, $Expectation)
    if ($Output.Length -gt 65536) { return $false }
    $lines = $Output -split '
?
'
    $expected = @{
        result = 'passed'
        updatedInnerPayloadUuidXml = 'present'
        managedSantaMode = 'monitor'
        managedSyncState = $Expectation.state
    }
    if ($Expectation.state -eq 'present') {
        $expected.managedSyncOrigin = $Expectation.origin
        $expected.managedCredentialFingerprint = $Expectation.credentialFingerprint
    } elseif (@($lines -cmatch '^managed(?:SyncOrigin|CredentialFingerprint)=').Count -ne 0) { return $false }
    foreach ($key in $expected.Keys) {
        $found = @($lines -cmatch "^$key=")
        if ($found.Count -ne 1 -or $found[0] -cne "$key=$($expected[$key])") { return $false }
    }
    $captured = @($lines -cmatch '^capturedAtUtc=')
    if ($captured.Count -ne 1 -or $captured[0] -cnotmatch '^capturedAtUtc=(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)$') { return $false }
    $stamp = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse($Matches[1], [ref]$stamp)) { return $false }
    return ($stamp -gt [DateTimeOffset]$Expectation.capturedAfterUtc -and $stamp -le [DateTimeOffset]::UtcNow.AddMinutes(5))
}

function Get-SantaHealthFailureDiagnostic {
    param($Result)
    $output = $Result.script_output
    $errors = $Result.script_errors
    if ($output -isnot [string] -or $output.Length -gt 65536 -or
        ($null -ne $errors -and ($errors -isnot [string] -or $errors.Length -gt 4096))) { return }
    $observations = $output -split '\r?\n'
    $lines = @($observations) + @($errors -split '\r?\n')
    $markers = @($lines -cmatch '^result=')
    $reasons = @($lines -cmatch '^reason=')
    $captures = @($observations -cmatch '^capturedAtUtc=')
    if ($markers.Count -ne 1 -or $markers[0] -cne 'result=failed' -or
        $reasons.Count -ne 1 -or $captures.Count -ne 1) { return }
    $reason = $reasons[0].Substring('reason='.Length)
    $knownReasons = @(
        'Unable to read MDM enrollment status.'
        'santactl version failed.'
        'Installed Santa version did not match the expected release.'
        'santactl status failed.'
        'Santa was not in Monitor mode.'
        'Santa doctor did not confirm System Integrity Protection.'
        'Santa doctor reported a configuration error.'
        'Unable to read Endpoint Security extension state.'
        'Santa Endpoint Security extension was absent.'
        'Multiple Santa Endpoint Security extension rows were found.'
        'Santa Endpoint Security extension did not have the expected Team ID and active state.'
        'Santa sync preflight timed out.'
        'santactl doctor reported an unexpected failure.'
    )
    if ($reason -cnotin $knownReasons) { return }
    $capturedAt = $captures[0].Substring('capturedAtUtc='.Length)
    $parsedCapture = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParseExact($capturedAt, "yyyy-MM-dd'T'HH:mm:ss'Z'",
            [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal,
            [ref]$parsedCapture)) { return }
    $modeLines = @($observations -match '^\s*Mode[ \t]*\|')
    $monitorModeObserved = $modeLines.Count -eq 1 -and $modeLines[0] -match '^\s*Mode[ \t]*\|[ \t]*Monitor[ \t]*$'
    $syncPreflightTimedOut = $observations -ccontains 'syncPreflight=timed-out'
    if ($reason -ceq 'Santa sync preflight timed out.' -and -not $syncPreflightTimedOut) { return }
    return [ordered]@{
        capturedAtUtc = $capturedAt
        reason = $reason
        monitorModeObserved = $monitorModeObserved
        systemIntegrityProtectionConfirmed = $observations -ccontains '[+] System Integrity Protection is enabled'
        noConfigurationErrorsObserved = $observations -ccontains '[+] No configuration errors detected'
        endpointSecurityActiveObserved = $observations -ccontains 'endpointSecurity=active'
        syncPreflightTimedOut = $syncPreflightTimedOut
    }
}

# Keep the success artifact separate. The action receipt can retain allowlisted
# health observations and never contains raw transcripts, tokens or signed URLs.
$receipt = $null
function Save-ActionReceipt {
    param([string] $State, [string] $Status = '')
    $receipt.state = $State
    $receipt.action.status = $Status
    $receipt.updatedUtc = [DateTime]::UtcNow.ToString('o')
    $directory = [IO.Path]::GetDirectoryName($ReceiptPath)
    [IO.Directory]::CreateDirectory($directory) | Out-Null
    $temporary = Join-Path $directory ([IO.Path]::GetRandomFileName())
    try {
        $options = [IO.FileStreamOptions]::new()
        $options.Mode = [IO.FileMode]::CreateNew
        $options.Access = [IO.FileAccess]::Write
        if (-not $IsWindows) { $options.UnixCreateMode = [IO.UnixFileMode]::UserRead -bor [IO.UnixFileMode]::UserWrite }
        $stream = [IO.FileStream]::new($temporary, $options)
        try {
            if ($IsWindows) {
                $acl = [Security.AccessControl.FileSecurity]::new()
                $acl.SetAccessRuleProtection($true, $false)
                $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
                $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'Allow'))
                Set-Acl -LiteralPath $temporary -AclObject $acl
            }
            $bytes = [Text.Encoding]::UTF8.GetBytes(($receipt | ConvertTo-Json -Depth 12))
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush($true)
        } finally { $stream.Dispose() }
        [IO.File]::Move($temporary, $ReceiptPath, $true)
    } finally { if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force } }
}

# Serialize invocations sharing a receipt. Keep the empty lock file: deleting it
# after unlocking would let another invocation lock an unlinked file.
[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($ReceiptPath)) | Out-Null
$lockOptions = [IO.FileStreamOptions]::new()
$lockOptions.Mode = [IO.FileMode]::OpenOrCreate
$lockOptions.Access = [IO.FileAccess]::Write
$lockOptions.Share = [IO.FileShare]::None
if (-not $IsWindows) { $lockOptions.UnixCreateMode = [IO.UnixFileMode]::UserRead -bor [IO.UnixFileMode]::UserWrite }
try { $receiptLock = [IO.FileStream]::new("$ReceiptPath.lock", $lockOptions) }
catch { throw 'Another invocation holds this receipt, or the receipt directory is not writable.' }

try {
# Refuse accidental replay or resumption against a different target.
$actionPattern = '^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$'
$terminalStates = @('verified-completion','action-failed','action-timeout','command-failed','binding-mismatch')
$knownStatuses = @('Pending','InProgress','Succeeded','Failed','Cancelled','Rejected','TimeOut')
$saved = $null
if (Test-Path -LiteralPath $ReceiptPath) {
    $saved = Get-Content -LiteralPath $ReceiptPath -Raw | ConvertFrom-Json -AsHashtable -DateKind String
    if (-not ($Resume -or $ExistingActionId -or $ReuseReceipt)) { throw 'An action receipt already exists. Use Resume for a saved ID; do not resubmit an uncertain action.' }
    if ($saved.schemaVersion -ne '1.0' -or $saved.template -ne 'azd-santa' -or $saved.tenantId -ine $ExpectedTenantId -or $saved.account -ine $ExpectedAccount -or
        $saved.machine.id -ine $MachineId -or $saved.machine.name -ine $ExpectedMachineName -or
        $saved.action.scriptName -ine $ScriptName -or [string]$saved.action.expectedRuleSha256 -cne $ExpectedRuleSha256) {
        throw 'Existing action receipt does not match the selected action, script, account, tenant and machine.'
    }
    if (($saved.managedProfileExpectation | ConvertTo-Json -Compress) -cne ($profileExpectation | ConvertTo-Json -Compress)) {
        throw 'Saved action does not match the managed profile expectation.'
    }
    $savedId = [string]$saved.action.id
    if ($Resume -or $ReuseReceipt) {
        if ($savedId -notmatch $actionPattern) { throw 'The action receipt has no valid saved ID. Recover the original action ID before resuming.' }
        $ExistingActionId = $savedId
    } elseif ($savedId -and $savedId -ine $ExistingActionId) {
        throw 'Existing action receipt does not match the selected action ID.'
    }
    if ($ReuseReceipt -and $saved.state -ceq 'verified-completion') {
        if ($saved.action.status -cne 'Succeeded' -or $saved.resultSha256 -notmatch '^[a-f0-9]{64}$' -or
            -not (Test-Path -LiteralPath $ResultPath -PathType Leaf) -or
            (Get-FileHash -LiteralPath $ResultPath -Algorithm SHA256).Hash -ine $saved.resultSha256) {
            throw 'The existing verified action result is unavailable or differs from its receipt. Preserve the evidence.'
        }
        return [pscustomobject]@{ state = 'verified-completion'; receiptPath = $ReceiptPath; reused = $true }
    }
    if ($saved.state -in $terminalStates) { throw 'The existing action receipt already records a terminal outcome. Preserve it and the corresponding result.' }
} elseif ($Resume) {
    throw 'No saved action receipt is available to resume.'
}

    if (-not (Get-Command az -ErrorAction SilentlyContinue)) { throw 'Azure CLI is required for its cached browser/WAM token.' }
    $accountJson = (& az account show --query '{tenantId:tenantId,user:user.name}' --output json --only-show-errors) -join [Environment]::NewLine
    if ($LASTEXITCODE -ne 0) { throw 'Azure CLI could not inspect the active account.' }
    $account = $accountJson | ConvertFrom-Json
    if ([string]$account.tenantId -ine $ExpectedTenantId -or [string]$account.user -ine $ExpectedAccount) {
        throw 'Azure CLI account or tenant did not match the selected Defender context.'
    }
    $token = ([string]((& az account get-access-token --resource 'https://api.securitycenter.microsoft.com' --tenant $ExpectedTenantId --query accessToken --output tsv --only-show-errors) -join '')).Trim()
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($token)) { throw 'Azure CLI could not obtain a Defender for Endpoint token.' }
    $client = if ($ownsClient) { [Net.Http.HttpClient]::new() } else { $HttpClient }
    $client.DefaultRequestHeaders.Authorization = [Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $token)

    $machine = Invoke-DefenderJson -Method GET -Uri "https://api.security.microsoft.com/api/machines/$MachineId"
    if ([string]$machine.id -ine $MachineId -or [string]$machine.computerDnsName -ine $ExpectedMachineName -or [string]$machine.osPlatform -ine 'macOS') {
        throw "Defender machine binding mismatch: $($machine.computerDnsName) / $($machine.osPlatform) / $($machine.id)"
    }
    if ($profileExpectation -and [string]$machine.aadDeviceId -ine $profileExpectation.entraDeviceId) {
        throw 'Defender machine does not match the exact selected Entra device.'
    }
    if ([string]$machine.onboardingStatus -ine 'Onboarded') { throw "Defender machine '$ExpectedMachineName' is not onboarded." }

    $library = Invoke-DefenderJson -Method GET -Uri 'https://api.security.microsoft.com/api/libraryfiles'
    $scripts = @($library.value | Where-Object fileName -ieq $ScriptName)
    if ($scripts.Count -ne 1 -or [string]$scripts[0].description -notmatch '(?i)managed by azd-santa') {
        throw "The exact azd-santa-owned Live Response script '$ScriptName' is not published once in the library."
    }
    if ($ExpectedRuleSha256) {
        $localScript = Join-Path $PSScriptRoot 'live-response/Get-SantaRuleReceipt.sh'
        if ($scripts[0].hasParameters -ne $true -or
            (Get-FileHash -LiteralPath $localScript -Algorithm SHA256).Hash -ine [string]$scripts[0].sha256) {
            throw 'Publish the exact Santa rule diagnostic as a parameterized script before running it.'
        }
    }

    if ($profileExpectation) {
        $localProfileScript = Join-Path $PSScriptRoot 'live-response/Get-SantaProfileState.sh'
        if ((Get-FileHash -LiteralPath $localProfileScript -Algorithm SHA256).Hash -ine [string]$scripts[0].sha256) {
            throw 'Publish the exact managed profile diagnostic before running it.'
        }
    }
    $receipt = [ordered]@{
        schemaVersion = '1.0'; template = 'azd-santa'; updatedUtc = ''; state = 'submitted'
        tenantId = $ExpectedTenantId; account = $ExpectedAccount
        machine = [ordered]@{ id = $MachineId; name = $ExpectedMachineName }
        action = [ordered]@{ id = $ExistingActionId; status = ''; scriptName = $ScriptName }
    }
    if ($profileExpectation) { $receipt.managedProfileExpectation = $profileExpectation }
    $commandParameters = @([ordered]@{ key = 'ScriptName'; value = $ScriptName })
    if ($ExpectedRuleSha256) {
        $receipt.action.expectedRuleSha256 = $ExpectedRuleSha256
        $commandParameters += [ordered]@{ key = 'Args'; value = $ExpectedRuleSha256 }
    }
    if (-not $ExistingActionId) { Save-ActionReceipt -State 'submission-uncertain' }
    $action = if ($ExistingActionId) {
        [pscustomobject]@{ id = $ExistingActionId }
    } else {
        Invoke-DefenderJson -Method POST -Uri "https://api.security.microsoft.com/api/machines/$MachineId/runliveresponse" -Body ([ordered]@{
            Commands = @([ordered]@{ type = 'RunScript'; params = $commandParameters })
            Comment = "azd-santa health verification for $ExpectedMachineName"
        })
    }
    if ([string]$action.id -notmatch $actionPattern) {
        throw 'Defender did not return a valid Live Response action ID. Preserve the private receipt.'
    }

    $receipt.action.id = [string]$action.id
    $lastStatus = ''
    if ($ExistingActionId) {
        if ($saved.action.status -in $knownStatuses) { $lastStatus = [string]$saved.action.status }
        Save-ActionReceipt -State 'observing' -Status $lastStatus
    } else {
        Save-ActionReceipt -State 'submitted'
    }
    $completed = $null
    for ($poll = 0; $poll -lt $MaximumPolls; $poll++) {
        $completed = Invoke-DefenderJson -Method GET -Uri "https://api.security.microsoft.com/api/machineactions/$($action.id)" -AllowNotFound
        if ($null -eq $completed) {
            Save-ActionReceipt -State 'not-yet-visible' -Status $lastStatus
            if ($poll + 1 -lt $MaximumPolls -and $PollIntervalSeconds -gt 0) { Start-Sleep -Seconds $PollIntervalSeconds }
            continue
        }
        if ([string]$completed.type -ine 'LiveResponse' -or [string]$completed.id -ine [string]$action.id -or [string]$completed.machineId -ine $MachineId -or [string]$completed.computerDnsName -ine $ExpectedMachineName) {
            Save-ActionReceipt -State 'binding-mismatch'
            throw 'Live Response action was not bound to the expected action and machine.'
        }
        if ([string]$completed.status -in $knownStatuses) { $lastStatus = [string]$completed.status }
        Save-ActionReceipt -State 'pending' -Status $lastStatus
        if ([string]$completed.status -in @('Succeeded','Failed','Cancelled','Rejected','TimeOut')) { break }
        if ($poll + 1 -lt $MaximumPolls -and $PollIntervalSeconds -gt 0) { Start-Sleep -Seconds $PollIntervalSeconds }
    }
    if ([string]$completed.status -eq 'TimeOut') {
        Save-ActionReceipt -State 'action-timeout' -Status 'TimeOut'
        throw 'Live Response action explicitly reported a service-side timeout. See the private receipt.'
    }
    if ([string]$completed.status -in @('Failed','Cancelled','Rejected')) {
        Save-ActionReceipt -State 'action-failed' -Status ([string]$completed.status)
        throw "Live Response action explicitly reported '$($completed.status)'. See the private receipt."
    }
    if ([string]$completed.status -ne 'Succeeded') {
        Save-ActionReceipt -State 'polling-timeout' -Status $lastStatus
        Write-Warning 'Live Response remains unverified after the polling window. Use Resume with the same private receipt.'
        return [pscustomobject]@{ state = 'polling-timeout'; receiptPath = $ReceiptPath }
    }
    $command = @($completed.commands | Where-Object index -eq 0)
    $scriptParameters = @($command[0].command.params | Where-Object key -eq 'ScriptName')
    $argsParameters = @($command[0].command.params | Where-Object key -eq 'Args')
    if ($command.Count -ne 1 -or [string]$command[0].command.type -ine 'RunScript' -or
        $scriptParameters.Count -ne 1 -or [string]$scriptParameters[0].value -cne $ScriptName -or
        ($ExpectedRuleSha256 -and ($argsParameters.Count -ne 1 -or [string]$argsParameters[0].value -cne $ExpectedRuleSha256))) {
        Save-ActionReceipt -State 'binding-mismatch' -Status 'Succeeded'
        throw 'Live Response command was not bound to the selected script.'
    }
    if ($command.Count -ne 1 -or [string]$command[0].commandStatus -ne 'Completed') {
        $state = if ($command.Count -eq 1 -and [string]$command[0].commandStatus -in @('Failed','Cancelled','Rejected')) { 'command-failed' } else { 'command-unverified' }
        Save-ActionReceipt -State $state -Status 'Succeeded'
        throw 'Live Response RunScript command is not verified as complete. See the private receipt.'
    }

    Save-ActionReceipt -State 'result-unverified' -Status 'Succeeded'
    $link = Invoke-DefenderJson -Method GET -Uri "https://api.security.microsoft.com/api/machineactions/$($action.id)/GetLiveResponseResultDownloadLink(index=0)"
    if ([string]::IsNullOrWhiteSpace([string]$link.value)) { throw 'Defender did not return a Live Response result link.' }
    $ownsResultClient = $null -eq $ResultHttpClient
    $resultClient = if ($ownsResultClient) { [Net.Http.HttpClient]::new() } else { $ResultHttpClient }
    try {
        $resultText = $resultClient.GetStringAsync([string]$link.value).GetAwaiter().GetResult()
    } catch {
        throw 'Live Response result download could not be verified. The signed URL is redacted.'
    } finally { if ($ownsResultClient) { $resultClient.Dispose() } }
    try { $result = $resultText | ConvertFrom-Json } catch { throw 'Live Response output was unreadable JSON; content is redacted.' }
    if ([string]$result.script_name -cne $ScriptName) {
        Save-ActionReceipt -State 'binding-mismatch' -Status 'Succeeded'
        throw 'Live Response output was not bound to the selected script.'
    }
    $exitCode = 0
    $hasExitCode = $null -ne $result.exit_code -and [int]::TryParse([string]$result.exit_code, [ref]$exitCode)
    if (-not $hasExitCode -or $exitCode -ne 0 -or [string]$result.script_output -notmatch '(?m)^result=passed$') {
        $state = if ($hasExitCode -and $exitCode -ne 0) { 'command-failed' } elseif ([string]$result.script_output -match '(?m)^result=failed$') { 'command-failed' } else { 'result-unverified' }
        if ($ScriptName -ceq 'Get-SantaHealth.sh' -and $hasExitCode -and $exitCode -eq 1) {
            $diagnostic = Get-SantaHealthFailureDiagnostic -Result $result
            if ($diagnostic) { $receipt.healthFailure = $diagnostic }
        }
        Save-ActionReceipt -State $state -Status 'Succeeded'
        throw 'Santa Live Response output did not verify a passed result.'
    }
    if ($ExpectedRuleSha256) {
        $reportedRule = @(([string]$result.script_output -split '\r?\n') -cmatch '^ruleSha256=')
        if ($reportedRule.Count -ne 1 -or $reportedRule[0] -cne "ruleSha256=$ExpectedRuleSha256") {
            Save-ActionReceipt -State 'binding-mismatch' -Status 'Succeeded'
            throw 'Live Response output was not bound to the expected rule.'
        }
    }
    if ($profileExpectation -and -not (Test-SelectedManagedProfileOutput ([string]$result.script_output) $profileExpectation)) {
        Save-ActionReceipt -State 'binding-mismatch' -Status 'Succeeded'
        throw 'Defender completed the action, but the fresh managed profile output did not match the selected state.'
    }
    New-Item -ItemType Directory -Path (Split-Path -Parent $ResultPath) -Force | Out-Null
    [ordered]@{
        schemaVersion = '1.0'; template = 'azd-santa'; capturedUtc = [DateTime]::UtcNow.ToString('o')
        tenantId = $ExpectedTenantId; account = $ExpectedAccount
        machine = [ordered]@{ id = $machine.id; name = $machine.computerDnsName; entraDeviceId = $machine.aadDeviceId; osPlatform = $machine.osPlatform; version = $machine.version; lastSeen = $machine.lastSeen }
        action = [ordered]@{ id = $action.id; status = $completed.status; scriptName = $ScriptName }
        result = $result
    } | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $ResultPath -Encoding UTF8
    $receipt.resultSha256 = (Get-FileHash -LiteralPath $ResultPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Save-ActionReceipt -State 'verified-completion' -Status 'Succeeded'
    $completedLabel = if ($ScriptName -eq 'Get-SantaHealth.sh') { 'Live Response health check passed' } else { 'Live Response diagnostic completed' }
    Write-Host "$completedLabel for $ExpectedMachineName. Result: $ResultPath" -ForegroundColor Green
} catch {
    if ($null -ne $receipt -and $receipt.state -in @('submitted','observing','pending','not-yet-visible')) {
        Save-ActionReceipt -State 'polling-error' -Status $lastStatus
    }
    throw
} finally {
    $receiptLock.Dispose()
    if ($ownsClient -and $client) { $client.Dispose() }
}
