#Requires -Version 7.6
BeforeAll {
    $script:root = Split-Path $PSScriptRoot -Parent
    Import-Module (Join-Path $script:root 'scripts/Santa.Candidates.psm1') -Force
    $script:fixture = Get-Content (Join-Path $PSScriptRoot 'fixtures/candidates/events.json') -Raw
    $script:evaluation = [datetimeoffset]'2026-09-22T00:00:00Z'
    $script:expiry = $script:evaluation.AddDays(7)
    function Write-Input([string]$Text) {
        $path = Join-Path $TestDrive ([guid]::NewGuid().ToString() + '.json')
        [IO.File]::WriteAllText($path, $Text, [Text.UTF8Encoding]::new($false))
        $path
    }
    function New-Draft([string]$Text = $script:fixture, [string]$Policy = 'BLOCKLIST') {
        $output = Join-Path $TestDrive ([guid]::NewGuid().ToString() + '.json')
        New-SantaRuleCandidate -InputPath (Write-Input $Text) -OutputPath $output -Policy $Policy -EvaluationTime $script:evaluation -ReviewExpiresAt $script:expiry | Out-Null
        Get-Content -LiteralPath $output -Raw
    }
    function Get-Hash([string]$Text) {
        [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Text))).ToLowerInvariant()
    }
    function Get-Event {
        ($script:fixture | ConvertFrom-Json -AsHashtable -DateKind String -NoEnumerate)[0]
    }
}

Describe 'Offline Santa candidate artifact verification' {
    BeforeAll {
        $script:checker = Join-Path $script:root 'scripts/Test-SantaRuleCandidate.ps1'
        $script:artifact = Join-Path $TestDrive 'generated-candidate.json'
        $script:evidencePath = Write-Input $script:fixture
        New-SantaRuleCandidate -InputPath $script:evidencePath -OutputPath $script:artifact `
            -Policy BLOCKLIST -EvaluationTime $script:evaluation -ReviewExpiresAt $script:expiry | Out-Null
        $script:generated = Get-Content -LiteralPath $script:artifact -Raw
    }

    It 'verifies a generated fixture and leaves its bytes intact' {
        $path = $script:artifact
        $before = (Get-FileHash -LiteralPath $path).Hash
        $before | Should -Be '9b56df7d7c11753de55b029130387acf477223a0b06f1266cc909d0fb0a49e24'
        $draft = ConvertFrom-Json $script:generated
        $result = & $script:checker -InputPath $path
        ($result.PSObject.Properties.Name -join ',') | Should -BeExactly 'candidateId,outputDigest'
        $result.candidateId | Should -BeExactly $draft.candidateId
        $result.outputDigest | Should -BeExactly $draft.outputDigest
        (Get-FileHash -LiteralPath $path).Hash | Should -BeExactly $before
    }

    It 'reproduces the known fixture without changing files or returning source fields' {
        $before = Get-ChildItem $TestDrive -Force -File | Get-FileHash
        $result = & $script:checker -InputPath $script:artifact -EvidencePath $script:evidencePath
        ($result.PSObject.Properties.Name -join ',') | Should -BeExactly 'candidateId,outputDigest,evidenceMatched'
        $result.evidenceMatched | Should -BeTrue
        $draft = ConvertFrom-Json $script:generated
        $result.candidateId | Should -BeExactly $draft.candidateId
        $result.outputDigest | Should -BeExactly $draft.outputDigest
        $after = Get-ChildItem $TestDrive -Force -File | Get-FileHash
        Compare-Object $before $after -Property Path, Hash | Should -BeNullOrEmpty
    }

    Context 'Explicit raw evidence' {
        BeforeAll {
            $firstRaw = Write-Input 'PRIVATE-CONTENT'
            $secondRaw = Join-Path $TestDrive 'PRIVATE-PATH[1].bin'
            [IO.File]::WriteAllBytes($secondRaw, [byte[]](255,0,1))
            $events = @((Get-Event), (Get-Event), (Get-Event))
            $events[1].eventId = 'evt-002'
            $events[2].eventId = 'evt-003'
            $events[0].rawEvidence.sha256 = $events[1].rawEvidence.sha256 = Get-Hash 'PRIVATE-CONTENT'
            $events[2].rawEvidence.sha256 = (Get-FileHash -LiteralPath $secondRaw).Hash.ToLowerInvariant()
            $json = ConvertTo-Json -InputObject $events -Depth 10
            $replay = @{ InputPath = Write-Input (New-Draft $json); EvidencePath = Write-Input $json }
        }

        It 'matches unordered binary files once per shared digest without exposing raw details' {
            $result = & $script:checker @replay -RawEvidencePath $secondRaw,$firstRaw
            ($result.PSObject.Properties.Name -join ',') | Should -BeExactly 'candidateId,outputDigest,evidenceMatched,rawEvidenceMatched'
            $result.rawEvidenceMatched | Should -BeTrue
            ($result | ConvertTo-Json) | Should -Not -Match "PRIVATE-|$($events[0].rawEvidence.sha256)|$($events[2].rawEvidence.sha256)"
        }

        It 'preserves review risks after a match' {
            Mock Get-Date -ModuleName Santa.Candidates { $script:evaluation.UtcDateTime } -ParameterFilter { $AsUTC }
            $result = Test-SantaRuleCandidate @replay -RawEvidencePath $firstRaw,$secondRaw -ForReview
            $result.rawEvidenceMatched | Should -BeTrue
            $result.riskFlags | Should -Contain 'raw-evidence-unverified'
        }

        It 'requires replay and rejects missing, extra, duplicate and substituted files' {
            { & $script:checker $replay.InputPath -RawEvidencePath $firstRaw } | Should -Throw '*requires EvidencePath*'
            { Test-SantaRuleCandidate @replay -RawEvidencePath $firstRaw } | Should -Throw '*distinct event digests*'
            { Test-SantaRuleCandidate @replay -RawEvidencePath $firstRaw,$secondRaw,$firstRaw } | Should -Throw '*distinct event digests*'
            foreach ($other in $firstRaw, (Write-Input 'PRIVATE-CONTENT'), (Write-Input 'PRIVATE-CHANGED')) {
                { Test-SantaRuleCandidate @replay -RawEvidencePath $firstRaw,$other } |
                    Should -Throw 'Raw evidence files must match the distinct event digests exactly.'
            }
        }

        It 'rejects remote, missing and oversized files with a private error' {
            foreach ($bad in 'https://PRIVATE-HOST/file', 'PRIVATE-DRIVE:/missing', (Write-Input ('x' * (1MB + 1)))) {
                { Test-SantaRuleCandidate @replay -RawEvidencePath $firstRaw,$bad } |
                    Should -Throw 'Cannot read raw evidence. Supply regular local files up to 1 MiB each.'
            }
        }
    }

    It 'requires matching evidence for review' {
        { & $script:checker $script:artifact -ForReview } | Should -Throw '*requires EvidencePath*'
        $changed = Write-Input $script:fixture.Replace('"DENY"', '"ALLOW"')
        { & $script:checker $script:artifact -ForReview -EvidencePath $changed } | Should -Throw '*do not match the supplied evidence*'
    }

    It 'binds review to both files even when only an unprojected raw reference changes' {
        Mock Get-Date -ModuleName Santa.Candidates { $script:evaluation.UtcDateTime } -ParameterFilter { $AsUTC }
        $original = Test-SantaRuleCandidate $script:artifact -EvidencePath $script:evidencePath -ForReview
        $original.candidateFileSha256 | Should -BeExactly (Get-FileHash -LiteralPath $script:artifact -Algorithm SHA256).Hash.ToLowerInvariant()
        $original.normalizedFileSha256 | Should -BeExactly (Get-FileHash -LiteralPath $script:evidencePath -Algorithm SHA256).Hash.ToLowerInvariant()

        $changed = Write-Input $script:fixture.Replace('retention://events/evt-001', 'retention://archive/evt-001')
        $review = Test-SantaRuleCandidate $script:artifact -EvidencePath $changed -ForReview
        $review.evidenceMatched | Should -BeTrue
        $review.evidenceDigest | Should -BeExactly $original.evidenceDigest
        $review.candidateFileSha256 | Should -BeExactly $original.candidateFileSha256
        $review.normalizedFileSha256 | Should -Not -Be $original.normalizedFileSha256
        $review.normalizedFileSha256 | Should -BeExactly (Get-FileHash -LiteralPath $changed -Algorithm SHA256).Hash.ToLowerInvariant()
    }

    It 'checks review at <boundary> without restricting historical replay' -ForEach @(
        @{ boundary = 'before evaluation'; days = 0; ticks = -1; valid = $false }
        @{ boundary = 'evaluation'; days = 0; ticks = 0; valid = $true }
        @{ boundary = 'last tick'; days = 7; ticks = -1; valid = $true }
        @{ boundary = 'expiry'; days = 7; ticks = 0; valid = $false }
    ) {
        $instant = $script:evaluation.AddDays($days).AddTicks($ticks).UtcDateTime
        Mock Get-Date -ModuleName Santa.Candidates { $instant } -ParameterFilter { $AsUTC }
        $params = @{ InputPath = $script:artifact; EvidencePath = $script:evidencePath }
        (Test-SantaRuleCandidate @params).evidenceMatched | Should -BeTrue
        if (-not $valid) {
            { Test-SantaRuleCandidate @params -ForReview } | Should -Throw '*outside*review window*'
            return
        }
        $result = Test-SantaRuleCandidate @params -ForReview
        $draft = ConvertFrom-Json $script:generated -DateKind String
        $result.evidenceMatched | Should -BeTrue
        $result.policy | Should -BeExactly 'BLOCKLIST'
        $result.binarySha256 | Should -BeExactly ('a' * 64)
        foreach ($key in 'candidateId','outputDigest','evidenceDigest','reviewExpiresAt') {
            $result.$key | Should -BeExactly $draft.$key
        }
        foreach ($key in 'eventCount','deviceCount','firstSeen','lastSeen') {
            $result.$key | Should -BeExactly $draft.observation.$key
        }
        ($result.riskFlags -join ',') | Should -BeExactly ($draft.riskFlags -join ',')
    }

    It 'rejects impossible standalone <field>' -ForEach @(
        @{ field = 'expiry'; old = '2026-09-29'; new = '2026-09-22'; errorText = '*ReviewExpiresAt*' }
        @{ field = 'duration'; old = '2026-09-29'; new = '2026-10-23'; errorText = '*30 days*' }
        @{ field = 'future observations'; old = '2026-09-21'; new = '2026-09-23'; errorText = '*observation times*' }
        @{ field = 'single event span'; old = '"firstSeen":"2026-09-21'; new = '"firstSeen":"2026-09-20'; errorText = '*observation times*' }
        @{ field = 'reversed times'; old = '"lastSeen":"2026-09-21'; new = '"lastSeen":"2026-09-20'; errorText = '*observation times*' }
        @{ field = 'device count'; old = '"deviceCount":1'; new = '"deviceCount":2'; errorText = '*observation counts*' }
        @{ field = 'event count'; old = '"eventCount":1'; new = '"eventCount":257'; errorText = '*observation counts*' }
    ) {
        $path = Write-Input $script:generated.Replace($old, $new)
        { Test-SantaRuleCandidate $path } | Should -Throw $errorText
    }

    It 'uses the recorded policy and exact UTC ticks across a date boundary' {
        $start = [datetimeoffset]'2026-09-22T01:59:59.9999999+02:00'
        $path = Join-Path $TestDrive 'midnight.json'
        New-SantaRuleCandidate -InputPath $script:evidencePath -OutputPath $path -Policy ALLOWLIST `
            -EvaluationTime $start -ReviewExpiresAt $start.AddTicks(1) | Out-Null
        (Test-SantaRuleCandidate -InputPath $path -EvidencePath $script:evidencePath).evidenceMatched | Should -BeTrue
    }

    It 'rejects a changed projection even when counts, times and binary are unchanged' {
        $changed = Write-Input $script:fixture.Replace('"DENY"', '"ALLOW"')
        { & $script:checker -InputPath $script:artifact -EvidencePath $changed } | Should -Throw '*do not match the supplied evidence*'
    }

    It 'rejects mixed, malformed, oversized and remote evidence' {
        $other = Get-Event
        $other.eventId = 'another'
        $other.binary.sha256 = 'c' * 64
        $mixed = Write-Input (ConvertTo-Json -InputObject @((Get-Event), $other) -Depth 20)
        { Test-SantaRuleCandidate $script:artifact -EvidencePath $mixed } | Should -Throw '*one binary SHA*'
        { Test-SantaRuleCandidate $script:artifact -EvidencePath (Write-Input '[{') } | Should -Throw
        { Test-SantaRuleCandidate $script:artifact -EvidencePath (Write-Input (' ' * (1MB + 1))) } | Should -Throw '*1 MiB*'
        { Test-SantaRuleCandidate $script:artifact -EvidencePath 'https://example.invalid/events' } | Should -Throw '*local filesystem*'
    }

    It 'rejects a self-consistent altered <field> with the original evidence digest' -ForEach @(
        @{ field = 'count'; original = '"eventCount":1'; replacement = '"eventCount":2' }
        @{ field = 'time'; original = '2026-09-21T18'; replacement = '2026-09-21T17' }
    ) {
        $payload = $script:generated.Replace($original, $replacement) -replace ',"outputDigest":"[0-9a-f]{64}"}$', '}'
        $identity = $payload -replace ',"candidateId":"candidate-[0-9a-f]{64}"', ''
        $id = 'candidate-' + (Get-Hash ("santa/candidate/1.1`n" + $identity))
        $payload = $payload -replace 'candidate-[0-9a-f]{64}', $id
        $path = Write-Input ($payload.Substring(0, $payload.Length - 1) + ',"outputDigest":"' + (Get-Hash $payload) + '"}')
        (Test-SantaRuleCandidate $path).candidateId | Should -BeExactly $id
        { Test-SantaRuleCandidate $path -EvidencePath $script:evidencePath } | Should -Throw '*do not match the supplied evidence*'
    }

    It 'rejects an edited output digest and edited rule content' {
        $badDigest = $script:generated -replace '("outputDigest":")[0-9a-f]{64}', ('$1' + ('f' * 64))
        { & $script:checker -InputPath (Write-Input $badDigest) } | Should -Throw '*outputDigest*'
        $badPolicy = $script:generated.Replace('BLOCKLIST', 'ALLOWLIST')
        { & $script:checker -InputPath (Write-Input $badPolicy) } | Should -Throw '*candidateId*'
    }

    It 'checks candidateId even if outputDigest was updated to match the edited identity' {
        $payload = ($script:generated -replace ',"outputDigest":"[0-9a-f]{64}"}$', '') -replace 'candidate-[0-9a-f]{64}', ('candidate-' + ('f' * 64))
        $edited = $payload + ',"outputDigest":"' + (Get-Hash ($payload + '}')) + '"}'
        { & $script:checker -InputPath (Write-Input $edited) } | Should -Throw '*candidateId*'
    }

    It 'rejects invalid schema, malformed JSON and escaped duplicate keys' {
        $badState = $script:generated.Replace('"state":"draft"', '"state":"approved"')
        { & $script:checker -InputPath (Write-Input $badState) } | Should -Throw '*candidate-1.1.schema.json*'
        { & $script:checker -InputPath (Write-Input '{"schemaVersion":') } | Should -Throw
        $duplicate = $script:generated.Replace('"eventCount":1', '"eventCount":1,"event\u0043ount":1')
        { & $script:checker -InputPath (Write-Input $duplicate) } | Should -Throw '*Duplicate JSON property*'
    }

    It 'rejects equivalent JSON with noncanonical bytes or timestamp encoding' {
        $reordered = $script:generated.Replace('"eventCount":1,"deviceCount":1', '"deviceCount":1,"eventCount":1')
        $escaped = $script:generated.Replace('"BLOCKLIST"', '"\u0042LOCKLIST"')
        foreach ($json in @($reordered, $escaped, ($script:generated + "`n"))) {
            { & $script:checker -InputPath (Write-Input $json) } | Should -Throw '*canonical 1.1 encoding*'
        }
        $shortTime = $script:generated.Replace('.0000000Z', 'Z')
        { & $script:checker -InputPath (Write-Input $shortTime) } | Should -Throw '*canonical UTC*'
        $badHex = $script:generated -replace '("evidenceDigest":"[0-9a-f]{64})"', '${1}\n"'
        { & $script:checker -InputPath (Write-Input $badHex) } | Should -Throw '*exactly 64 characters*'
    }

    It 'bounds local input and rejects non-UTF-8 and BOM-prefixed input' {
        { & $script:checker -InputPath 'https://example.invalid/candidate.json' } | Should -Throw '*local filesystem*'
        { & $script:checker -InputPath (Write-Input (' ' * (1MB + 1))) } | Should -Throw '*1 MiB*'
        { & $script:checker -InputPath (Write-Input (('[' * 33) + '0' + (']' * 33))) } | Should -Throw
        { & $script:checker -InputPath (Write-Input ([char]0xFEFF + $script:generated)) } | Should -Throw
        $path = Write-Input ''
        [IO.File]::WriteAllBytes($path, [byte[]]@(0xff, 0xfe))
        { & $script:checker -InputPath $path } | Should -Throw
    }

    It '<operation> rejects a Unix FIFO before opening it' -Skip:$IsWindows -ForEach @(
        @{ operation = 'Verifier'; entryPoint = 'Test-SantaRuleCandidate.ps1' }
        @{ operation = 'Generator'; entryPoint = 'New-SantaRuleCandidate.ps1' }
    ) {
        $mkfifo = Get-Command mkfifo -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $mkfifo) {
            Set-ItResult -Skipped -Because 'mkfifo is unavailable'
            return
        }

        $fifo = Join-Path $TestDrive 'candidate.fifo'
        try {
            $PSNativeCommandUseErrorActionPreference = $false
            $creationOutput = & $mkfifo.Source $fifo 2>&1
            if ($LASTEXITCODE -ne 0) {
                Set-ItResult -Skipped -Because "mkfifo could not create a FIFO in TestDrive: $creationOutput"
                return
            }

            # A FIFO with no writer can block the child if it tries to open it.
            $start = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME 'pwsh'))
            $start.UseShellExecute = $false
            $start.RedirectStandardError = $true
            $output = Join-Path $TestDrive 'fifo-draft.json'
            $arguments = @('-NoProfile', '-NonInteractive', '-File', (Join-Path $script:root "scripts/$entryPoint"), '-InputPath', $fifo)
            if ($operation -eq 'Generator') {
                $arguments += @('-OutputPath', $output, '-Policy', 'BLOCKLIST',
                    '-EvaluationTime', '2026-09-22T00:00:00Z', '-ReviewExpiresAt', '2026-09-29T00:00:00Z')
            }
            foreach ($argument in $arguments) {
                $start.ArgumentList.Add($argument)
            }
            $child = [Diagnostics.Process]::Start($start)
            try {
                if (-not $child.WaitForExit(5000)) {
                    throw "$operation timed out waiting for FIFO rejection."
                }
                $child.StandardError.ReadToEnd() | Should -Match 'Input must be a regular non-reparse file'
                $child.ExitCode | Should -Be 1
            } finally {
                try {
                    if (-not $child.HasExited) {
                        $child.Kill()
                        $child.WaitForExit(1000) | Should -BeTrue -Because 'the timed-out child must exit after being killed'
                    }
                } finally { $child.Dispose() }
            }
            if ($operation -eq 'Generator') {
                Test-Path -LiteralPath $output | Should -BeFalse
            }
        } finally { [IO.File]::Delete($fifo) }
    }

    It 'rejects a candidate reached through a Windows junction parent' -Skip:(-not $IsWindows) {
        $target = Join-Path $TestDrive 'candidate-target'
        $null = [IO.Directory]::CreateDirectory($target)
        $name = [IO.Path]::GetFileName($script:artifact)
        [IO.File]::Copy($script:artifact, (Join-Path $target $name))
        $junction = Join-Path $TestDrive 'candidate-junction'
        try {
            $null = New-Item -ItemType Junction -Path $junction -Target $target -ErrorAction Stop
        } catch {
            Set-ItResult -Skipped -Because "a junction could not be created in TestDrive: $($_.Exception.Message)"
            return
        }
        try {
            $path = Join-Path $junction $name
            [IO.File]::Exists($path) | Should -BeTrue
            { & $script:checker -InputPath $path } | Should -Throw '*Reparse paths are not supported*'
        } finally {
            # Nonrecursive deletion removes the junction entry without walking its target.
            [IO.Directory]::Delete($junction)
        }
    }
}

Describe 'Offline Santa candidate boundary' {
    It 'emits a reproducible schema-valid draft and independent digest chain' {
        $json = New-Draft
        $draft = $json | ConvertFrom-Json -DateKind String
        ($json | Test-Json -SchemaFile (Join-Path $script:root 'schemas/candidate-1.1.schema.json')) | Should -BeTrue
        $draft.state | Should -Be 'draft'
        $draft.counterfactual.affectedBinaryCount | Should -BeNullOrEmpty
        $draft.evidenceDigest | Should -Be '780da2bc46578d8a1935dee9c5c06e12fb81f544c0771c5fadac2e8c22e1f642'
        # Recompute directly from public output bytes; no production hash/encoder helper.
        $withoutOutputDigest = $json.Substring(0, $json.LastIndexOf(',"outputDigest":')) + '}'
        $draft.outputDigest | Should -Be (Get-Hash $withoutOutputDigest)
        $identity = $withoutOutputDigest -replace ',"candidateId":"candidate-[0-9a-f]{64}"', ''
        $draft.candidateId | Should -Be ('candidate-' + (Get-Hash ("santa/candidate/1.1`n" + $identity)))
        $json | Should -Be (New-Draft)
        $json | Should -Match '"evaluationTime":"2026-09-22T00:00:00.0000000Z"'
    }
    It 'is stable across event/property order, duplicates and cultures' {
        $event = Get-Event
        $other = Get-Event; $other.eventId = 'EVT-002'; $other.decision = 'ALLOW'; $other.device.pseudonymousId = 'DEVICE-OTHER'
        $first = ConvertTo-Json -InputObject @($event, $other) -Depth 20 -Compress
        $reversed = [ordered]@{}
        $keys = [string[]]@($event.Keys); [Array]::Reverse($keys)
        foreach ($key in $keys) { $reversed[$key] = $event[$key] }
        $second = ConvertTo-Json -InputObject @($other, $reversed, $event) -Depth 20
        $culture = [Threading.Thread]::CurrentThread.CurrentCulture
        try {
            [Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]'en-US'
            $a = New-Draft $first
            [Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]'tr-TR'
            $b = New-Draft $second
            $a | Should -Be $b
            (Test-SantaRuleCandidate (Write-Input $a) -EvidencePath (Write-Input $second)).evidenceMatched | Should -BeTrue
            ($b | ConvertFrom-Json).observation.eventCount | Should -Be 2
        } finally { [Threading.Thread]::CurrentThread.CurrentCulture = $culture }
    }
    It 'treats IDs and device pseudonyms case-sensitively' {
        $event = Get-Event; $other = Get-Event
        $other.eventId = $event.eventId.ToUpperInvariant()
        $other.device.pseudonymousId = $event.device.pseudonymousId.ToUpperInvariant()
        $draft = New-Draft (ConvertTo-Json -InputObject @($event, $other) -Depth 20) | ConvertFrom-Json
        $draft.observation.eventCount | Should -Be 2
        $draft.observation.deviceCount | Should -Be 2
    }
    It 'requires an explicit policy rather than deriving approval from a decision' {
        $allowed = $script:fixture.Replace('"DENY"', '"ALLOW"')
        (New-Draft $allowed 'ALLOWLIST' | ConvertFrom-Json).proposedRule.policy | Should -Be 'ALLOWLIST'
        (New-Draft $allowed 'BLOCKLIST' | ConvertFrom-Json).proposedRule.policy | Should -Be 'BLOCKLIST'
        (New-Draft $script:fixture 'allowlist' | ConvertFrom-Json).proposedRule.policy | Should -Be 'ALLOWLIST'
    }
    It 'rejects conflicting duplicate IDs even when only ignored metadata changes' {
        $event = Get-Event; $other = Get-Event; $other.rawEvidence.reference = 'private://changed'
        { New-Draft (ConvertTo-Json -InputObject @($event, $other) -Depth 20) } | Should -Throw '*different content*'
    }
    It 'rejects duplicate property names including escaped names and nested objects' {
        { New-Draft '[{"eventId":"a","event\u0049d":"b"}]' } | Should -Throw '*Duplicate JSON property*'
        { New-Draft '[{"device":{"pseudonymousId":"a","pseudonymousId":"b"}}]' } | Should -Throw '*Duplicate JSON property*'
    }
    It 'rejects empty, nonarray, malformed, mixed-binary and invalid-schema input' {
        { New-Draft '[]' } | Should -Throw '*1 to 256*'
        { New-Draft '{}' } | Should -Throw '*1 to 256*'
        { New-Draft '[null]' } | Should -Throw '*event.schema.json*'
        { New-Draft '[{' } | Should -Throw
        $event = Get-Event; $other = Get-Event; $other.eventId = 'another'; $other.binary.sha256 = 'c' * 64
        { New-Draft (ConvertTo-Json -InputObject @($event, $other) -Depth 20) } | Should -Throw '*one binary SHA*'
        { New-Draft $script:fixture.Replace('"DENY"', '"INVALID"') } | Should -Throw '*event.schema.json*'
    }
    It 'rejects future events and invalid review windows' {
        { New-Draft $script:fixture.Replace('2026-09-21T18:00:00Z', '2026-09-23T18:00:00Z') } | Should -Throw '*after EvaluationTime*'
        $path = Write-Input $script:fixture; $out = Join-Path $TestDrive 'invalid-ttl.json'
        foreach ($end in @($script:evaluation, $script:evaluation.AddDays(-1), $script:evaluation.AddDays(30).AddTicks(1))) {
            { New-SantaRuleCandidate -InputPath $path -OutputPath $out -Policy BLOCKLIST -EvaluationTime $script:evaluation -ReviewExpiresAt $end } | Should -Throw '*within 30 days*'
        }
    }
    It 'requires exact lowercase hexadecimal hashes without trailing whitespace' {
        $event = Get-Event; $event.binary.sha256 = ('a' * 64) + "`n"
        { New-Draft (ConvertTo-Json -InputObject @($event) -Depth 20) } | Should -Throw
        $event = Get-Event; $event.rawEvidence.sha256 = 'B' * 64
        { New-Draft (ConvertTo-Json -InputObject @($event) -Depth 20) } | Should -Throw
    }
    It 'enforces byte, event, UTF-8 and JSON-depth limits' {
        { New-Draft (' ' * (1MB + 1)) } | Should -Throw '*1 MiB*'
        $event = ($script:fixture | ConvertFrom-Json -DateKind String)[0] | ConvertTo-Json -Depth 20 -Compress
        { New-Draft ('[' + ((@($event) * 257) -join ',') + ']') } | Should -Throw '*1 to 256*'
        (New-Draft ('[' + ((@($event) * 256) -join ',') + ']') | ConvertFrom-Json).observation.eventCount | Should -Be 1
        { New-Draft (('[' * 34) + '0' + (']' * 34)) } | Should -Throw
        $path = Write-Input ''; [IO.File]::WriteAllBytes($path, [byte[]]@(0xff, 0xfe))
        { New-SantaRuleCandidate -InputPath $path -OutputPath (Join-Path $TestDrive 'utf8.json') -Policy BLOCKLIST -EvaluationTime $script:evaluation -ReviewExpiresAt $script:expiry } | Should -Throw
    }
    It 'omits planted source identifiers, paths, references and signing metadata' {
        $event = Get-Event
        $event.eventId = 'EVENT-SECRET-CANARY'; $event.device.pseudonymousId = 'DEVICE-SECRET-CANARY'
        $event.binary.path = '/PRIVATE-PATH-CANARY'; $event.binary.teamId = 'TEAM-SECRET-CANARY'; $event.binary.signingId = 'SIGNING-SECRET-CANARY'
        $event.rawEvidence.reference = 'https://PRIVATE-REF-CANARY/?token=SECRET'
        $json = New-Draft (ConvertTo-Json -InputObject @($event) -Depth 20)
        $json | Should -Not -Match 'CANARY|token=|eventId|pseudonymousId|rawEvidence|signingId'
    }
    It 'keeps WhatIf mutation-free and never overwrites an existing file' {
        $path = Write-Input $script:fixture; $hash = (Get-FileHash $path).Hash
        $out = Join-Path $TestDrive 'whatif.json'
        $result = & (Join-Path $script:root 'scripts/New-SantaRuleCandidate.ps1') -InputPath $path -OutputPath $out -Policy BLOCKLIST -EvaluationTime $script:evaluation -ReviewExpiresAt $script:expiry -WhatIf
        $result.whatIf | Should -BeTrue
        Test-Path $out | Should -BeFalse
        (Get-FileHash $path).Hash | Should -Be $hash
        [IO.File]::WriteAllText($out, 'preserve')
        { New-SantaRuleCandidate -InputPath $path -OutputPath $out -Policy BLOCKLIST -EvaluationTime $script:evaluation -ReviewExpiresAt $script:expiry } | Should -Throw '*already exists*'
        Get-Content $out -Raw | Should -Be 'preserve'
    }
    It 'rejects remote, nonfilesystem, missing-parent and reparse paths' {
        $path = Write-Input $script:fixture
        foreach ($out in @('https://example.invalid/x', '\\server\share\x', 'env:PATH', (Join-Path $TestDrive 'missing/candidate.json'))) {
            { New-SantaRuleCandidate -InputPath $path -OutputPath $out -Policy BLOCKLIST -EvaluationTime $script:evaluation -ReviewExpiresAt $script:expiry } | Should -Throw
        }
        Test-Path (Join-Path $TestDrive 'missing') | Should -BeFalse
        $target = Join-Path $TestDrive 'target'; $null = New-Item -ItemType Directory -Path $target
        $link = Join-Path $TestDrive 'link'
        $kind = if ($IsWindows) { 'Junction' } else { 'SymbolicLink' }
        $null = New-Item -ItemType $kind -Path $link -Target $target
        try {
            { New-SantaRuleCandidate -InputPath $path -OutputPath (Join-Path $link 'draft.json') -Policy BLOCKLIST -EvaluationTime $script:evaluation -ReviewExpiresAt $script:expiry } | Should -Throw '*Reparse*'
        } finally { Remove-Item -LiteralPath $link -Force }
    }
    It 'keeps the draft contract closed and cannot claim a measured counterfactual or omit risks' {
        $schema = Join-Path $script:root 'schemas/candidate-1.1.schema.json'
        $draft = New-Draft | ConvertFrom-Json -AsHashtable -DateKind String
        $draft.counterfactual.affectedBinaryCount = 0
        (ConvertTo-Json $draft -Depth 20 | Test-Json -SchemaFile $schema -ErrorAction SilentlyContinue) | Should -BeFalse
        $draft.counterfactual.affectedBinaryCount = $null; $draft.riskFlags = @()
        (ConvertTo-Json $draft -Depth 20 | Test-Json -SchemaFile $schema -ErrorAction SilentlyContinue) | Should -BeFalse
        $draft = New-Draft | ConvertFrom-Json -AsHashtable -DateKind String
        $draft.proposedRule.target = 'unapproved'
        (ConvertTo-Json $draft -Depth 20 | Test-Json -SchemaFile $schema -ErrorAction SilentlyContinue) | Should -BeFalse
    }
}
