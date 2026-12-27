#Requires -Version 7.6
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# JsonElement preserves source types and case; explicitly reject duplicate keys.
if (-not ('AzdSanta.CandidateJson' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.Text.Json;
namespace AzdSanta {
  public static class CandidateJson {
    public static byte[] Canonical(JsonElement value) {
      using var stream = new MemoryStream();
      using (var writer = new Utf8JsonWriter(stream)) Write(writer, value);
      return stream.ToArray();
    }
    static void Write(Utf8JsonWriter writer, JsonElement value) {
      if (value.ValueKind == JsonValueKind.Object) {
        var properties = value.EnumerateObject().ToArray();
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var property in properties)
          if (!names.Add(property.Name)) throw new InvalidDataException("Duplicate JSON property name.");
        writer.WriteStartObject();
        foreach (var property in properties.OrderBy(p => p.Name, StringComparer.Ordinal)) {
          writer.WritePropertyName(property.Name); Write(writer, property.Value);
        }
        writer.WriteEndObject();
      } else if (value.ValueKind == JsonValueKind.Array) {
        writer.WriteStartArray(); foreach (var item in value.EnumerateArray()) Write(writer, item); writer.WriteEndArray();
      } else value.WriteTo(writer);
    }
  }
}
'@
}

function Write-SantaJsonValue {
    param([System.Text.Json.Utf8JsonWriter]$Writer, [AllowNull()][object]$Value)
    if ($null -eq $Value) { $Writer.WriteNullValue() }
    elseif ($Value -is [string]) { $Writer.WriteStringValue([string]$Value) }
    elseif ($Value -is [int] -or $Value -is [long]) { $Writer.WriteNumberValue([long]$Value) }
    elseif ($Value -is [Collections.IDictionary]) {
        $Writer.WriteStartObject()
        foreach ($key in $Value.Keys) { $Writer.WritePropertyName([string]$key); Write-SantaJsonValue $Writer $Value[$key] }
        $Writer.WriteEndObject()
    }
    elseif ($Value -is [array]) {
        $Writer.WriteStartArray()
        foreach ($item in $Value) { Write-SantaJsonValue $Writer $item }
        $Writer.WriteEndArray()
    }
    else { throw 'Unsupported canonical JSON value type.' }
}

function ConvertTo-SantaJsonByteArray {
    param([object]$Value)
    $stream = [IO.MemoryStream]::new()
    $writer = [System.Text.Json.Utf8JsonWriter]::new($stream)
    try { Write-SantaJsonValue $writer $Value; $writer.Flush(); return ,$stream.ToArray() }
    finally { $writer.Dispose(); $stream.Dispose() }
}

function Get-SantaDigest {
    param([byte[]]$Bytes, [string]$Domain = '')
    if ($Domain) { $Bytes = [Text.Encoding]::UTF8.GetBytes("$Domain`n") + $Bytes }
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}

function Resolve-SantaCandidatePath {
    param([string]$Path, [switch]$NewFile)
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path -match '^(?:[\\/]{2}|[a-z][a-z0-9+.-]*://)') {
        throw 'Paths must be local filesystem paths.'
    }
    $provider = $null; $drive = $null
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path, [ref]$provider, [ref]$drive)
    if ($provider.Name -ne 'FileSystem' -or ($IsWindows -and $full.Substring(2).Contains(':'))) { throw 'Paths must be local filesystem paths.' }
    if ($IsWindows -and [IO.DriveInfo]::new([IO.Path]::GetPathRoot($full)).DriveType -eq 'Network') { throw 'Network drives are not supported.' }
    $parent = [IO.Path]::GetDirectoryName($full)
    if (-not [IO.Directory]::Exists($parent)) { throw 'The parent directory must already exist.' }
    for ($cursor = $parent; $cursor; $cursor = [IO.Path]::GetDirectoryName($cursor)) {
        if ([IO.File]::GetAttributes($cursor) -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse paths are not supported.' }
    }
    if ($NewFile) {
        if (Test-Path -LiteralPath $full) { throw 'Output already exists.' }
    } elseif (-not [IO.File]::Exists($full) -or ([IO.File]::GetAttributes($full) -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Input must be a regular non-reparse file.'
    }
    $full
}

function Read-SantaCandidateInput {
    param([string]$inputFile)

    # On Unix, File.Exists also accepts special files such as FIFOs.
    if (-not $IsWindows) {
        & /bin/test -f $inputFile
        if ($LASTEXITCODE -ne 0) { throw 'Input must be a regular non-reparse file.' }
    }
    $stream = [IO.File]::Open($inputFile, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        $length = $stream.Length
        if ($length -gt 1MB) { throw 'Input exceeds the 1 MiB limit.' }
        $bytes = [byte[]]::new([int]$length)
        $stream.ReadExactly($bytes, 0, $bytes.Length)
        if ($stream.ReadByte() -ne -1) { throw 'Input changed while being read.' }
    } finally { $stream.Dispose() }
    return ,$bytes
}

function New-SantaRuleCandidate {
    <#
    .SYNOPSIS
    Creates one offline Santa candidate draft from selected normalized events.
    .DESCRIPTION
    Validates bounded local input and writes a new deterministic, privacy-reduced
    draft. No authentication, publication, assignment or endpoint action occurs.
    .EXAMPLE
    New-SantaRuleCandidate -InputPath ./events.json -Policy BLOCKLIST -EvaluationTime '2026-09-22T00:00:00Z' -ReviewExpiresAt '2026-09-29T00:00:00Z' -OutputPath ./draft.json -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$InputPath,
        [Parameter(Mandatory)][ValidateSet('ALLOWLIST', 'BLOCKLIST')][string]$Policy,
        [Parameter(Mandatory)][datetimeoffset]$EvaluationTime,
        [Parameter(Mandatory)][datetimeoffset]$ReviewExpiresAt,
        [Parameter(Mandatory)][string]$OutputPath
    )
    $outputFile = Resolve-SantaCandidatePath $OutputPath -NewFile
    $draft = New-SantaCandidateDraft $InputPath $Policy $EvaluationTime $ReviewExpiresAt
    $outputBytes = $draft.bytes
    if ($PSCmdlet.ShouldProcess($outputFile, 'Create offline Santa draft (no rule publication)')) {
        $output = [IO.File]::Open($outputFile, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $output.Write($outputBytes, 0, $outputBytes.Length) } finally { $output.Dispose() }
    }
    [pscustomobject]@{ candidateId = $draft.candidateId; outputDigest = $draft.outputDigest; eventCount = $draft.eventCount; outputPath = $outputFile; whatIf = [bool]$WhatIfPreference }
}

function Assert-SantaReviewWindow {
    param([datetimeoffset]$EvaluationTime, [datetimeoffset]$ReviewExpiresAt)

    if ($ReviewExpiresAt -le $EvaluationTime -or ($ReviewExpiresAt - $EvaluationTime) -gt [timespan]::FromDays(30)) {
        throw 'ReviewExpiresAt must be after EvaluationTime and within 30 days.'
    }
}

function New-SantaCandidateDraft {
    param(
        [string]$InputPath, [string]$Policy, [datetimeoffset]$EvaluationTime, [datetimeoffset]$ReviewExpiresAt,
        [Collections.Generic.HashSet[string]]$RawDigests, [switch]$ForReview
    )

    Assert-SantaReviewWindow $EvaluationTime $ReviewExpiresAt
    $inputFile = Resolve-SantaCandidatePath $InputPath
    $bytes = Read-SantaCandidateInput $inputFile
    $null = [Text.UTF8Encoding]::new($false, $true).GetString($bytes)
    $options = [System.Text.Json.JsonDocumentOptions]::new(); $options.MaxDepth = 32
    $document = [System.Text.Json.JsonDocument]::Parse([ReadOnlyMemory[byte]]::new($bytes), $options)
    try {
        # Validate duplicate keys across the whole tree before schema conversion.
        $null = [AzdSanta.CandidateJson]::Canonical($document.RootElement)
        if ($document.RootElement.ValueKind -ne 'Array' -or $document.RootElement.GetArrayLength() -notin 1..256) {
            throw 'Input must be a JSON array of 1 to 256 events.'
        }
        $events = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
        $schema = Join-Path $PSScriptRoot '../schemas/event.schema.json'
        foreach ($element in $document.RootElement.EnumerateArray()) {
            $raw = $element.GetRawText()
            if (-not (Test-Json -Json $raw -SchemaFile $schema -ErrorAction SilentlyContinue)) { throw 'Event does not satisfy event.schema.json.' }
            $normalizedEvent = ConvertFrom-Json -InputObject $raw -AsHashtable -DateKind String -Depth 32
            if ($normalizedEvent.binary.sha256 -cnotmatch '\A[0-9a-f]{64}\z' -or $normalizedEvent.rawEvidence.sha256 -cnotmatch '\A[0-9a-f]{64}\z') {
                throw 'Event SHA-256 values must be exactly 64 lowercase hexadecimal characters.'
            }
            $observed = [datetimeoffset]::Parse($normalizedEvent.observedAt, [Globalization.CultureInfo]::InvariantCulture)
            if ($observed -gt $EvaluationTime) { throw 'Event timestamp is after EvaluationTime.' }
            $fingerprint = Get-SantaDigest ([AzdSanta.CandidateJson]::Canonical($element))
            if ($events.ContainsKey($normalizedEvent.eventId)) {
                if ($events[$normalizedEvent.eventId].fingerprint -cne $fingerprint) { throw 'Duplicate event ID has different content.' }
                continue
            }
            $events.Add($normalizedEvent.eventId, @{ event = $normalizedEvent; observed = $observed; fingerprint = $fingerprint })
        }
    } finally { $document.Dispose() }
    $ids = [string[]]@($events.Keys); [Array]::Sort($ids, [StringComparer]::Ordinal)
    $devices = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $evidence = @(); $binary = $null; $first = [datetimeoffset]::MaxValue; $last = [datetimeoffset]::MinValue
    foreach ($id in $ids) {
        $item = $events[$id]; $normalizedEvent = $item.event
        if ($null -ne $binary -and $binary -cne $normalizedEvent.binary.sha256) { throw 'Events must select exactly one binary SHA-256.' }
        $binary = $normalizedEvent.binary.sha256
        if ($null -ne $RawDigests) { $null = $RawDigests.Add($normalizedEvent.rawEvidence.sha256) }
        $null = $devices.Add($normalizedEvent.device.pseudonymousId)
        if ($item.observed -lt $first) { $first = $item.observed }
        if ($item.observed -gt $last) { $last = $item.observed }
        $evidence += [ordered]@{
            observedAt = $item.observed.UtcDateTime.ToString('o'); decision = $normalizedEvent.decision
            binarySha256 = $binary; devicePseudonymousId = $normalizedEvent.device.pseudonymousId; rawEvidenceSha256 = $normalizedEvent.rawEvidence.sha256
        }
    }
    $candidate = [ordered]@{
        schemaVersion = '1.1'; state = 'draft'
        evaluationTime = $EvaluationTime.UtcDateTime.ToString('o'); reviewExpiresAt = $ReviewExpiresAt.UtcDateTime.ToString('o')
        evidenceDigest = Get-SantaDigest (ConvertTo-SantaJsonByteArray $evidence) 'santa/evidence/1.1'
        observation = [ordered]@{ firstSeen = $first.UtcDateTime.ToString('o'); lastSeen = $last.UtcDateTime.ToString('o'); eventCount = $ids.Length; deviceCount = $devices.Count }
        proposedRule = [ordered]@{ ruleType = 'BINARY'; identifier = $binary; policy = $Policy.ToUpperInvariant(); scope = 'global' }
        counterfactual = [ordered]@{ status = 'not-performed'; affectedBinaryCount = $null }
        riskFlags = @('review-required', 'counterfactual-not-performed', 'raw-evidence-unverified', 'client-application-unproven')
        generator = [ordered]@{ name = 'azd-santa'; version = '0.1.0' }
    }
    $candidate.Insert(1, 'candidateId', 'candidate-' + (Get-SantaDigest (ConvertTo-SantaJsonByteArray $candidate) 'santa/candidate/1.1'))
    $candidate.Add('outputDigest', (Get-SantaDigest (ConvertTo-SantaJsonByteArray $candidate)))
    [pscustomobject]@{
        bytes = ConvertTo-SantaJsonByteArray $candidate
        normalizedFileSha256 = if ($ForReview) { Get-SantaDigest $bytes }
        candidateId = $candidate.candidateId
        outputDigest = $candidate.outputDigest
        eventCount = $ids.Length
    }
}

function ConvertTo-SantaCandidateFieldOrder {
    param([Collections.IDictionary]$Value, [Collections.IDictionary]$Schema)

    # The 1.1 contract lists fields in wire order, including nested objects.
    $ordered = [ordered]@{}
    foreach ($name in $Schema.required) {
        $field = $Value[$name]
        if ($field -is [Collections.IDictionary]) {
            $field = ConvertTo-SantaCandidateFieldOrder $field $Schema.properties[$name]
        }
        $ordered.Add($name, $field)
    }
    $ordered
}

function Test-SantaRuleCandidate {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$InputPath,
        [ValidateNotNullOrEmpty()][string]$EvidencePath,
        [switch]$ForReview,
        [ValidateNotNullOrEmpty()][string[]]$RawEvidencePath
    )

    $remaining = $null
    if ($PSBoundParameters.ContainsKey('RawEvidencePath')) {
        if (-not $EvidencePath) { throw 'RawEvidencePath requires EvidencePath.' }
        $remaining = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    }
    if ($ForReview -and -not $EvidencePath) { throw 'ForReview requires EvidencePath.' }
    $inputFile = Resolve-SantaCandidatePath $InputPath
    $bytes = Read-SantaCandidateInput $inputFile

    $utf8 = [Text.UTF8Encoding]::new($false, $true)
    $json = $utf8.GetString($bytes)
    $options = [System.Text.Json.JsonDocumentOptions]::new()
    $options.MaxDepth = 32
    $document = [System.Text.Json.JsonDocument]::Parse([ReadOnlyMemory[byte]]::new($bytes), $options)
    try {
        # Reuse duplicate-key detection before schema validation or conversion.
        $null = [AzdSanta.CandidateJson]::Canonical($document.RootElement)
    } finally { $document.Dispose() }

    $schema = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../schemas/candidate-1.1.schema.json') -Raw
    if (-not (Test-Json -Json $json -Schema $schema -ErrorAction SilentlyContinue)) {
        throw 'Candidate does not satisfy candidate-1.1.schema.json.'
    }
    $candidate = ConvertFrom-Json -InputObject $json -AsHashtable -DateKind String -Depth 32
    # A schema regex ending in $ can also match before a trailing newline.
    if ($candidate.evidenceDigest.Length -ne 64 -or $candidate.proposedRule.identifier.Length -ne 64) {
        throw 'Candidate evidenceDigest and rule identifier must be exactly 64 characters.'
    }
    $timestamps = foreach ($timestamp in @($candidate.evaluationTime, $candidate.reviewExpiresAt,
            $candidate.observation.firstSeen, $candidate.observation.lastSeen)) {
        $parsed = [datetimeoffset]::MinValue
        if (-not [datetimeoffset]::TryParseExact($timestamp, "yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'",
                [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) {
            throw 'Candidate timestamps must use canonical UTC encoding.'
        }
        $parsed
    }
    $evaluation, $expiry, $first, $last = $timestamps
    Assert-SantaReviewWindow $evaluation $expiry
    $observation = $candidate.observation
    if ($first -gt $last -or $last -gt $evaluation -or
        ($observation.eventCount -eq 1 -and $first -ne $last)) {
        throw 'Candidate observation times are inconsistent.'
    }
    if ($observation.eventCount -gt 256 -or $observation.deviceCount -gt $observation.eventCount) {
        throw 'Candidate observation counts are inconsistent.'
    }

    $canonical = ConvertTo-SantaCandidateFieldOrder $candidate (ConvertFrom-Json -InputObject $schema -AsHashtable)
    $encoded = $utf8.GetString((ConvertTo-SantaJsonByteArray $canonical))
    if (-not [string]::Equals($json, $encoded, [StringComparison]::Ordinal)) {
        throw 'Candidate bytes do not match the canonical 1.1 encoding.'
    }

    $canonical.Remove('outputDigest')
    $canonical.Remove('candidateId')
    $candidateId = 'candidate-' + (Get-SantaDigest (ConvertTo-SantaJsonByteArray $canonical) 'santa/candidate/1.1')
    if (-not [string]::Equals($candidateId, $candidate.candidateId, [StringComparison]::Ordinal)) {
        throw 'Candidate candidateId does not match the recomputed identity.'
    }

    $canonical.Insert(1, 'candidateId', $candidateId)
    $outputDigest = Get-SantaDigest (ConvertTo-SantaJsonByteArray $canonical)
    if (-not [string]::Equals($outputDigest, $candidate.outputDigest, [StringComparison]::Ordinal)) {
        throw 'Candidate outputDigest does not match the recomputed digest.'
    }

    $result = [ordered]@{ candidateId = $candidateId; outputDigest = $outputDigest }
    if ($PSBoundParameters.ContainsKey('EvidencePath')) {
        $draft = New-SantaCandidateDraft -InputPath $EvidencePath -Policy $candidate.proposedRule.policy `
            -EvaluationTime $evaluation -ReviewExpiresAt $expiry -RawDigests $remaining -ForReview:$ForReview
        if (-not [Linq.Enumerable]::SequenceEqual[byte]($bytes, $draft.bytes)) {
            throw 'Candidate bytes do not match the supplied evidence.'
        }
        $result.evidenceMatched = $true
        if ($null -ne $remaining) {
            $mismatch = 'Raw evidence files must match the distinct event digests exactly.'
            if ($RawEvidencePath.Count -ne $remaining.Count) { throw $mismatch }
            foreach ($path in $RawEvidencePath) {
                try {
                    $digest = Get-SantaDigest (Read-SantaCandidateInput (Resolve-SantaCandidatePath $path))
                } catch {
                    throw 'Cannot read raw evidence. Supply regular local files up to 1 MiB each.'
                }
                if (-not $remaining.Remove($digest)) { throw $mismatch }
            }
            $result.rawEvidenceMatched = $true
        }
    }
    if ($ForReview) {
        $now = Get-Date -AsUTC
        if ($now -lt $evaluation.UtcDateTime -or $now -ge $expiry.UtcDateTime) {
            throw 'Current UTC time is outside the candidate review window.'
        }
        $result.candidateFileSha256 = Get-SantaDigest $bytes
        $result.normalizedFileSha256 = $draft.normalizedFileSha256
        $result.policy = $candidate.proposedRule.policy
        $result.binarySha256 = $candidate.proposedRule.identifier
        $result.evidenceDigest = $candidate.evidenceDigest
        $result.eventCount = $observation.eventCount
        $result.deviceCount = $observation.deviceCount
        $result.firstSeen = $observation.firstSeen
        $result.lastSeen = $observation.lastSeen
        $result.reviewExpiresAt = $candidate.reviewExpiresAt
        $result.riskFlags = $candidate.riskFlags
    }
    [pscustomobject]$result
}

Export-ModuleMember -Function New-SantaRuleCandidate, Test-SantaRuleCandidate
