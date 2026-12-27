#Requires -Version 7.6
Set-StrictMode -Version Latest

function Resolve-SantaPlanPath {
    param([string] $Path, [switch] $NewFile)
    if (-not $Path -or $Path -match '^[a-zA-Z]+:' -and $Path -notmatch '^[a-zA-Z]:[\\/]' -or $Path.StartsWith('\\') -or $Path.StartsWith('//')) { throw 'SantaPlan.LocalInputRequired' }
    $full = [IO.Path]::GetFullPath($Path)
    if (-not $NewFile -and -not [IO.File]::Exists($full)) { throw 'SantaPlan.InputUnavailable' }
    $cursor = if ($NewFile) { [IO.Path]::GetDirectoryName($full) } else { $full }
    for (; $cursor; $cursor = [IO.Path]::GetDirectoryName($cursor)) {
        if ([IO.File]::GetAttributes($cursor) -band [IO.FileAttributes]::ReparsePoint) { throw 'SantaPlan.ReparseInputRejected' }
    }
    return $full
}

function Read-SantaPlanInput {
    param([string] $Path)
    $full = Resolve-SantaPlanPath $Path
    $stream = [IO.File]::Open($full, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        if ($stream.Length -gt 1MB) { throw 'SantaPlan.InputTooLarge' }
        $bytes = [byte[]]::new([int]$stream.Length)
        $stream.ReadExactly($bytes, 0, $bytes.Length)
    } finally { $stream.Dispose() }
    [pscustomobject]@{ text = [Text.UTF8Encoding]::new($false, $true).GetString($bytes); sha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant() }
}

function ConvertFrom-SantaPlanPlist {
    param([string] $Text)
    $settings = [Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [Xml.DtdProcessing]::Ignore
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = 1MB
    $reader = [Xml.XmlReader]::Create([IO.StringReader]::new($Text), $settings)
    $document = [Xml.XmlDocument]::new(); $document.XmlResolver = $null
    try { $document.Load($reader) } finally { $reader.Dispose() }
    function Read-ContainerChildren($Node) {
        foreach ($child in $Node.ChildNodes) {
            if ($child.NodeType -eq [Xml.XmlNodeType]::Element) {
                $child
            } elseif ($child.NodeType -in @([Xml.XmlNodeType]::Text, [Xml.XmlNodeType]::CDATA) -and
                -not [string]::IsNullOrWhiteSpace($child.Value)) {
                throw 'SantaPlan.MalformedContainer'
            }
        }
    }
    function Read-Value($Node, [int]$Depth = 0) {
        if ($Depth -gt 32) { throw 'SantaPlan.ProfileTooDeep' }
        if ($Node.NamespaceURI.Length -ne 0) { throw 'SantaPlan.UnsupportedPlistValue' }
        $children = @($Node.ChildNodes | Where-Object NodeType -eq ([Xml.XmlNodeType]::Element))
        switch -CaseSensitive ($Node.Name) {
            'dict' {
                $children = @(Read-ContainerChildren $Node)
                if ($children.Count % 2 -ne 0) { throw 'SantaPlan.MalformedDictionary' }
                $result = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
                for ($i = 0; $i -lt $children.Count; $i += 2) {
                    $key = $children[$i]
                    if ($key.NamespaceURI.Length -ne 0 -or -not [string]::Equals($key.Name, 'key', [StringComparison]::Ordinal) -or
                        $key.SelectSingleNode('*') -or $result.ContainsKey($key.InnerText)) {
                        throw 'SantaPlan.DuplicateOrInvalidKey'
                    }
                    $result.Add($key.InnerText, (Read-Value $children[$i + 1] ($Depth + 1)))
                }
                return ,$result
            }
            'array' {
                $values = @(Read-ContainerChildren $Node | ForEach-Object { Read-Value $_ ($Depth + 1) })
                return ,$values
            }
            'string' { if ($children.Count) { throw 'SantaPlan.MalformedScalar' }; return [string]$Node.InnerText }
            'integer' {
                $integer = 0L
                if ($children.Count -or -not [long]::TryParse($Node.InnerText, [Globalization.NumberStyles]::Integer,
                        [Globalization.CultureInfo]::InvariantCulture, [ref]$integer)) { throw 'SantaPlan.MalformedScalar' }
                return $integer
            }
            'true' { if ($Node.InnerText.Trim() -or $children.Count) { throw 'SantaPlan.MalformedScalar' }; return $true }
            'false' { if ($Node.InnerText.Trim() -or $children.Count) { throw 'SantaPlan.MalformedScalar' }; return $false }
            default { throw 'SantaPlan.UnsupportedPlistValue' }
        }
    }
    $root = $document.DocumentElement
    if ($root.NamespaceURI.Length -ne 0 -or -not [string]::Equals($root.Name, 'plist', [StringComparison]::Ordinal)) {
        throw 'SantaPlan.ProfileRequired'
    }
    $rootNodes = @(Read-ContainerChildren $root)
    if ($rootNodes.Count -ne 1 -or -not [string]::Equals($rootNodes[0].Name, 'dict', [StringComparison]::Ordinal)) {
        throw 'SantaPlan.ProfileRequired'
    }
    return Read-Value $rootNodes[0]
}

function Get-SantaPlanPayload {
    param($Profile)
    if (-not $Profile.ContainsKey('PayloadType') -or $Profile['PayloadType'] -isnot [string] -or
        -not [string]::Equals($Profile['PayloadType'], 'Configuration', [StringComparison]::Ordinal) -or -not $Profile.ContainsKey('PayloadContent')) { throw 'SantaPlan.ConfigurationProfileRequired' }
    if ($Profile['PayloadContent'] -isnot [array]) { throw 'SantaPlan.PayloadArrayRequired' }
    if ($Profile.ContainsKey('PayloadEnabled') -and ($Profile['PayloadEnabled'] -isnot [bool] -or -not $Profile['PayloadEnabled'])) { throw 'SantaPlan.DisabledProfileRejected' }
    $payloads = @($Profile['PayloadContent'])
    if ($payloads.Count -ne 1 -or $payloads[0] -isnot [Collections.Generic.Dictionary[string,object]] -or
        -not $payloads[0].ContainsKey('PayloadType') -or $payloads[0]['PayloadType'] -isnot [string] -or
        -not [string]::Equals($payloads[0]['PayloadType'], 'com.northpolesec.santa', [StringComparison]::Ordinal)) { throw 'SantaPlan.SingleSantaPayloadRequired' }
    if ($payloads[0].ContainsKey('PayloadEnabled') -and ($payloads[0]['PayloadEnabled'] -isnot [bool] -or -not $payloads[0]['PayloadEnabled'])) { throw 'SantaPlan.DisabledProfileRejected' }
    return ,$payloads[0]
}

function ConvertTo-SantaPlanCanonicalValue {
    param($Value)
    if ($Value -is [Collections.IDictionary] -or $Value -is [Collections.Generic.Dictionary[string,object]]) {
        $result = [Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
        $keys = [string[]]@($Value.Keys); [Array]::Sort($keys, [StringComparer]::Ordinal)
        foreach ($key in $keys) { $result[$key] = ConvertTo-SantaPlanCanonicalValue $Value[$key] }
        return $result
    }
    if ($Value -is [array]) { return ,@($Value | ForEach-Object { ConvertTo-SantaPlanCanonicalValue $_ }) }
    return $Value
}

function Get-SantaProviderProfilePlan {
    [CmdletBinding()]
    param(
        [switch] $EnablePlanning,
        [string] $ProviderProfilePath,
        [string] $QualificationPath,
        [string] $ReviewEvidencePath,
        [string] $OwnedReceiptPath,
        [string] $ExpectedTenantId,
        [string] $ExpectedGroupId,
        [string] $ExpectedConfigurationObjectId,
        [switch] $PrepareZentralReview,
        [string] $ExpectedSyncOrigin
    )
    if ($PSBoundParameters.ContainsKey('ExpectedSyncOrigin') -and -not $PrepareZentralReview) { throw 'SantaPlan.UnexpectedSyncOrigin' }
    if ($PrepareZentralReview -and -not $EnablePlanning) { throw 'SantaPlan.EnablePlanningRequired' }
    if (-not $EnablePlanning) {
        return [pscustomobject]@{ schemaVersion = '1.0'; state = 'disabled'; syncEnabled = $false; publicationAllowed = $false }
    }
    try {
        $root = Split-Path -Parent $PSScriptRoot
        foreach ($id in @($ExpectedTenantId,$ExpectedGroupId,$ExpectedConfigurationObjectId)) {
            $parsed = [guid]::Empty
            if (-not [guid]::TryParse($id, [ref]$parsed) -or $parsed -eq [guid]::Empty) { throw 'SantaPlan.ExactTargetRequired' }
        }
        $providerInput = Read-SantaPlanInput $ProviderProfilePath
        $receiptInput = Read-SantaPlanInput $OwnedReceiptPath
        $reviewInput = Read-SantaPlanInput $ReviewEvidencePath
        $lock = Get-Content -LiteralPath (Join-Path $root 'package/santa.lock.json') -Raw | ConvertFrom-Json
        $baselineInput = Read-SantaPlanInput (Join-Path $root 'profiles/generated/40-configuration.mobileconfig')
        if ($PrepareZentralReview) {
            $outputPath = Resolve-SantaPlanPath $QualificationPath -NewFile
            if ([string]::IsNullOrWhiteSpace($reviewInput.text) -or $reviewInput.sha256 -in @($providerInput.sha256, $receiptInput.sha256, $baselineInput.sha256)) {
                throw 'SantaPlan.ReviewEvidenceRequired'
            }
            $pin = Get-Content -LiteralPath (Join-Path $root 'experiments/server/zentral-source.lock.json') -Raw | ConvertFrom-Json -AsHashtable
            if ($pin -isnot [Collections.IDictionary] -or $pin['commit'] -isnot [string] -or
                $pin.commit -cnotmatch '\A[a-f0-9]{40}\z' -or $pin.commit -eq ('0' * 40)) {
                throw 'SantaPlan.InvalidZentralRevision'
            }
            $json = [ordered]@{
                schemaVersion = '1.0'; clientVersion = $lock.package.packageVersion; clientSourceCommit = $lock.release.sourceCommit
                providerRevision = $pin.commit; protocol = 'public-v1-json'; authMode = 'header-token'
                authHeaderName = 'Zentral-Authorization'; secretReferenceId = 'zentral-enrollment'
                profileSha256 = $providerInput.sha256; baselineSha256 = $baselineInput.sha256
                reviewEvidenceSha256 = $reviewInput.sha256; evidenceKind = 'offline-source-review'
                configurationDisposition = 'replace-owned-preserve-baseline'
            } | ConvertTo-Json
            $bytes = [Text.Encoding]::UTF8.GetBytes($json)
            $qualificationInput = @{ text = $json; sha256 = [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($bytes)) }
        } else {
            $qualificationInput = Read-SantaPlanInput $QualificationPath
        }
        # Schema validation emits no raw input or parser diagnostics to callers.
        if (-not (Test-Json -Json $qualificationInput.text -SchemaFile (Join-Path $root 'schemas/provider-plan-qualification.schema.json') -ErrorAction SilentlyContinue)) { throw 'SantaPlan.UnqualifiedContract' }
        $qualification = ConvertFrom-Json -InputObject $qualificationInput.text -AsHashtable -DateKind String
        if ($qualification.clientVersion -cne $lock.package.packageVersion -or $qualification.clientSourceCommit -cne $lock.release.sourceCommit) { throw 'SantaPlan.UnqualifiedClientVersion' }
        if ($qualification.providerRevision -match '^0+$' -or $qualification.reviewEvidenceSha256 -match '^0+$') { throw 'SantaPlan.UnqualifiedProviderVersion' }
        if ($qualification.reviewEvidenceSha256 -cne $reviewInput.sha256) { throw 'SantaPlan.ReviewEvidenceBindingMismatch' }
        if ($qualification.profileSha256 -cne $providerInput.sha256) { throw 'SantaPlan.ProfileReviewBindingMismatch' }
        if (-not (Test-Json -Json $receiptInput.text -SchemaFile (Join-Path $root 'schemas/intune-profile-receipt.schema.json') -ErrorAction SilentlyContinue)) { throw 'SantaPlan.InvalidOwnershipReceipt' }
        $receipt = ConvertFrom-Json -InputObject $receiptInput.text -AsHashtable -DateKind String
        if ($receipt.tenantId -ine $ExpectedTenantId -or $receipt.pilotGroup.id -ine $ExpectedGroupId -or $receipt.release -cne $lock.release.tag) { throw 'SantaPlan.OwnershipTargetMismatch' }
        $expectedProfiles = @('system-extension','tcc','service-management','configuration','notifications')
        if (@($receipt.profiles.id | Sort-Object -Unique).Count -ne 5 -or @($receipt.profiles | Where-Object { $_.id -notin $expectedProfiles -or $_.assignmentGroupId -ine $ExpectedGroupId }).Count) { throw 'SantaPlan.OwnershipSetMismatch' }
        $canonicalObjectIds = @(foreach ($profileId in $receipt.profiles.objectId) {
            $parsedObject = [guid]::Empty
            if (-not [guid]::TryParse($profileId, [ref]$parsedObject) -or $parsedObject -eq [guid]::Empty) { throw 'SantaPlan.InvalidOwnedObjectId' }
            $parsedObject.ToString('D')
        })
        if (@($canonicalObjectIds | Sort-Object -Unique).Count -ne 5) { throw 'SantaPlan.OwnershipSetMismatch' }
        $owned = @($receipt.profiles | Where-Object id -eq 'configuration')
        if ($owned.Count -ne 1 -or $owned[0].objectId -ine $ExpectedConfigurationObjectId) { throw 'SantaPlan.OwnershipTargetMismatch' }
        if ($qualification.baselineSha256 -cne $baselineInput.sha256) { throw 'SantaPlan.BaselineReviewBindingMismatch' }
        $baseline = Get-SantaPlanPayload (ConvertFrom-SantaPlanPlist $baselineInput.text)
        if (-not $baseline.ContainsKey('ClientMode') -or $baseline['ClientMode'] -isnot [long] -or $baseline['ClientMode'] -ne 1 -or $baseline.ContainsKey('SyncBaseURL')) { throw 'SantaPlan.UnsafeBaseline' }
        $profile = ConvertFrom-SantaPlanPlist $providerInput.text
        $payload = Get-SantaPlanPayload $profile
        $metadata = @('PayloadType','PayloadVersion','PayloadUUID','PayloadIdentifier','PayloadDisplayName','PayloadDescription','PayloadOrganization','PayloadEnabled')
        $allowed = @($metadata) + @($baseline.Keys) + @('SyncBaseURL','SyncExtraHeaders')
        foreach ($key in $payload.Keys) { if ($key -cnotin $allowed) { throw 'SantaPlan.UnsupportedSettingOrAuthMode' } }
        if (-not $payload.ContainsKey('SyncBaseURL') -or $payload['SyncBaseURL'] -isnot [string] -or -not $payload.ContainsKey('SyncExtraHeaders')) { throw 'SantaPlan.IncompleteProviderInput' }
        if ($payload['SyncBaseURL'] -match '[\x00-\x20\x7f]' -or $payload['SyncBaseURL'] -cne $payload['SyncBaseURL'].Trim()) { throw 'SantaPlan.UnsafeSyncUrl' }
        $uri = $null
        if (-not [uri]::TryCreate($payload['SyncBaseURL'], [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -cne 'https' -or -not $uri.Host -or $uri.UserInfo -or $uri.Query -or $uri.Fragment) { throw 'SantaPlan.UnsafeSyncUrl' }
        $headers = $payload['SyncExtraHeaders']
        if ($headers -isnot [Collections.Generic.Dictionary[string,object]] -or $headers.Count -ne 1 -or -not $headers.ContainsKey($qualification.authHeaderName) -or
            $headers[$qualification.authHeaderName] -isnot [string] -or $headers[$qualification.authHeaderName] -cnotmatch '\ABearer [^\s]+\z') { throw 'SantaPlan.AmbiguousOrIncompleteAuthentication' }
        if ($PrepareZentralReview) {
            $origin = $uri.GetLeftPart([UriPartial]::Authority)
            if (-not $origin.Equals($ExpectedSyncOrigin) -or -not $payload['SyncBaseURL'].Equals($origin + '/public/santa/sync/')) {
                throw 'SantaPlan.SyncTargetMismatch'
            }
            if ($headers[$qualification.authHeaderName] -cnotmatch '\ABearer [A-Za-z0-9]{64}\z') { throw 'SantaPlan.InvalidZentralTokenFormat' }
        }
        if ($payload.ContainsKey('ClientMode') -and ($payload['ClientMode'] -isnot [long] -or $payload['ClientMode'] -ne 1)) { throw 'SantaPlan.ModeChangeRejected' }
        $effective = [ordered]@{}; $overlaps = @()
        foreach ($key in $baseline.Keys) { if ($key -cnotin $metadata) { $effective[$key] = $baseline[$key] } }
        foreach ($key in $payload.Keys) {
            if ($key -cin $metadata) { continue }
            if ($effective.Contains($key)) {
                $overlaps += $key
                $old = ConvertTo-Json -InputObject (ConvertTo-SantaPlanCanonicalValue $effective[$key]) -Depth 32 -Compress
                $new = ConvertTo-Json -InputObject (ConvertTo-SantaPlanCanonicalValue $payload[$key]) -Depth 32 -Compress
                if ($old -cne $new) { throw 'SantaPlan.ConflictingBaselineSetting' }
            }
            $effective[$key] = $payload[$key]
        }
        # Only a digest of the in-memory effective settings leaves this function.
        $canonical = ConvertTo-Json -InputObject (ConvertTo-SantaPlanCanonicalValue $effective) -Depth 32 -Compress
        $effectiveDigest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($canonical))).ToLowerInvariant()
        $result = [pscustomobject][ordered]@{
            schemaVersion = '1.0'; state = 'draft-native-qualification-required'; syncEnabled = $false; publicationAllowed = $false; providerSelection = 'unresolved'
            target = [ordered]@{ tenantId = $ExpectedTenantId; groupId = $ExpectedGroupId; configurationObjectId = $ExpectedConfigurationObjectId }
            operation = 'replace-owned-configuration-after-separate-approval'; additionalProfileAllowed = $false
            clientVersion = $lock.package.packageVersion; providerRevision = $qualification.providerRevision; protocol = $qualification.protocol; authMode = $qualification.authMode
            secretReferenceId = $qualification.secretReferenceId; qualificationKind = $qualification.evidenceKind
            fingerprints = [ordered]@{ providerProfile = $providerInput.sha256; baseline = $baselineInput.sha256; qualification = $qualificationInput.sha256; ownershipReceipt = $receiptInput.sha256; effectiveSettings = $effectiveDigest }
            overlappingSettings = @($overlaps | Sort-Object); preservedBaselineSettings = @('ClientMode','EnableSilentMode','ModeNotificationMonitor','StaticRules')
            remainingGates = @('provider-selection','operator-MFA-and-enrollment','single-effective-configuration-review','exact-target-publication-approval','native-client-rule-and-rollback-proof')
        }
        if ($PrepareZentralReview) {
            $tempPath = [IO.Path]::Combine([IO.Path]::GetDirectoryName($outputPath), [IO.Path]::GetRandomFileName())
            $stream = [IO.File]::Open($tempPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
            try {
                try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
                [IO.File]::Move($tempPath, $outputPath, $false)
            } catch {
                [IO.File]::Delete($tempPath)
                throw
            }
        }
        return $result
    } catch {
        if ($_.Exception.Message -cmatch '^SantaPlan\.[A-Za-z]+$') { throw }
        throw 'SantaPlan.InvalidInputOrUnavailableFile'
    }
}

function Read-SantaReviewedProviderMaterial {
    param([hashtable]$Arguments)
    # Private in-memory material only. Public planning remains digest-only and
    # publicationAllowed=false; a plan is never authorization to publish.
    $plan=Get-SantaProviderProfilePlan @Arguments -EnablePlanning
    $provider=Read-SantaPlanInput $Arguments.ProviderProfilePath
    $baseline=Read-SantaPlanInput (Join-Path (Split-Path $PSScriptRoot -Parent) 'profiles/generated/40-configuration.mobileconfig')
    $qualification=Read-SantaPlanInput $Arguments.QualificationPath
    $receipt=Read-SantaPlanInput $Arguments.OwnedReceiptPath
    $review=Read-SantaPlanInput $Arguments.ReviewEvidencePath
    if($provider.sha256 -cne $plan.fingerprints.providerProfile -or $baseline.sha256 -cne $plan.fingerprints.baseline -or
        $qualification.sha256 -cne $plan.fingerprints.qualification -or $receipt.sha256 -cne $plan.fingerprints.ownershipReceipt) { throw 'SantaPlan.InputChanged' }
    $contract=ConvertFrom-Json $qualification.text -AsHashtable -DateKind String
    if($review.sha256 -cne $contract.reviewEvidenceSha256) { throw 'SantaPlan.InputChanged' }
    [pscustomobject]@{plan=$plan;baseline=$baseline.text;payload=(Get-SantaPlanPayload (ConvertFrom-SantaPlanPlist $provider.text))
        qualification=$contract;receipt=(ConvertFrom-Json $receipt.text -AsHashtable -DateKind String)}
}

function Assert-SantaBaselineSyncRemoval {
    param([string]$Payload,[bool]$AllowSyncRemoval)
    try {
        $text=[Text.UTF8Encoding]::new($false,$true).GetString([Convert]::FromBase64String($Payload))
        if([Text.Encoding]::UTF8.GetByteCount($text) -gt 1MB) { throw 'Bound' }
        $settings=Get-SantaPlanPayload (ConvertFrom-SantaPlanPlist $text)
        if(($settings.ContainsKey('SyncBaseURL') -or $settings.ContainsKey('SyncExtraHeaders')) -and -not $AllowSyncRemoval) {
            throw 'SantaPlan.ExplicitSyncRemovalRequired'
        }
    } catch {
        if($_.Exception.Message -ceq 'SantaPlan.ExplicitSyncRemovalRequired') { throw 'SantaPlan.ExplicitSyncRemovalRequired' }
        throw 'SantaPlan.RemoteConfigurationRejected'
    }
}

function Get-SantaWorkshopProfileInspection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $ProfilePath,
        [Parameter(Mandatory)][string] $ExpectedTenantHost
    )
    try {
        # Take only the nonsecret canonical tenant hostname, never a credential URL.
        if ($ExpectedTenantHost -notmatch '\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.workshop\.cloud\z') {
            throw 'SantaWorkshop.TenantHostRequired'
        }
        $inputFile = Read-SantaPlanInput $ProfilePath
        $payload = Get-SantaPlanPayload (ConvertFrom-SantaPlanPlist $inputFile.text)
        if ($payload.ContainsKey('ClientMode') -and ($payload['ClientMode'] -isnot [long] -or $payload['ClientMode'] -ne 1)) {
            throw 'SantaWorkshop.MonitorRequired'
        }

        $url = $payload['SyncBaseURL']
        $hostPattern = [regex]::Escape($ExpectedTenantHost)
        if ($url -isnot [string] -or $url -cnotmatch "\Ahttps://(?i:(?<certificate>mtls\.)?$hostPattern)/santa/?\z") {
            throw 'SantaWorkshop.SyncTargetMismatch'
        }
        $certificateEndpoint = -not [string]::IsNullOrEmpty($Matches['certificate'])
        $headers = $payload['SyncExtraHeaders']
        $hasCertificateSettings = @($payload.Keys | Where-Object { $_ -clike 'ClientAuthCertificate*' }).Count -gt 0
        if ($certificateEndpoint) {
            if ($payload.ContainsKey('SyncExtraHeaders')) { throw 'SantaWorkshop.CertificateAndHeadersRequireReview' }
            $authentication = 'certificate-channel-review-required'
        } else {
            if ($hasCertificateSettings -or $headers -isnot [Collections.Generic.Dictionary[string,object]] -or
                $headers.Count -ne 1 -or -not $headers.ContainsKey('Authorization') -or
                $headers['Authorization'] -isnot [string] -or $headers['Authorization'] -cnotmatch '\ABearer [!-~]+\z') {
                throw 'SantaWorkshop.TokenEnvelopeRequiresReview'
            }
            $authentication = 'bearer-header-observed'
        }
        if ($payload.ContainsKey('SyncEnableProtoTransfer') -and $payload['SyncEnableProtoTransfer'] -isnot [bool]) {
            throw 'SantaWorkshop.InvalidTransferSetting'
        }
        $transfer = if (-not $payload.ContainsKey('SyncEnableProtoTransfer')) { 'unspecified' }
            elseif ($payload['SyncEnableProtoTransfer']) { 'binary' }
            else { 'json' }
        $known = [Collections.Generic.HashSet[string]]::new([string[]]@(
            'PayloadType','PayloadVersion','PayloadUUID','PayloadIdentifier','PayloadDisplayName','PayloadDescription',
            'PayloadOrganization','PayloadEnabled','ClientMode','SyncBaseURL','SyncExtraHeaders','SyncEnableProtoTransfer'
        ), [StringComparer]::Ordinal)
        $extra = @($payload.Keys | Where-Object { -not $known.Contains($_) }).Count
        $lock = Get-Content -Raw -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'package/santa.lock.json') | ConvertFrom-Json
        [pscustomobject]@{
            state = 'review-required'
            profileSha256 = $inputFile.sha256
            pinnedClientVersion = $lock.package.packageVersion
            expectedWorkshopTargetMatched = $true
            clientMode = if ($payload.ContainsKey('ClientMode')) { 'monitor' } else { 'unspecified' }
            authentication = $authentication
            transferSetting = $transfer
            additionalSettingCount = $extra
            publicationAllowed = $false
        }
    } catch {
        if ($_.Exception.Message -cmatch '\ASantaWorkshop\.[A-Za-z]+\z') { throw }
        throw 'SantaWorkshop.ProfileUnreadableOrMalformed'
    }
}

Export-ModuleMember -Function Get-SantaProviderProfilePlan
