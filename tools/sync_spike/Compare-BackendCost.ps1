#Requires -Version 7.6
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $Path
)

$ErrorActionPreference = 'Stop'

function Assert-Fields($Value, [string] $Field, [string[]] $Allowed) {
    if ($Value -isnot [System.Collections.IDictionary]) {
        throw "$Field requires a JSON object."
    }
    foreach ($key in $Value.Keys) {
        if ($key -cnotin $Allowed) { throw "Unknown field $Field.$key." }
    }
}

function Assert-Text($Value, [string] $Field) {
    if ($Value -isnot [string] -or [string]::IsNullOrWhiteSpace($Value)) {
        throw "$Field requires text."
    }
}

function ConvertFrom-WorksheetElement([System.Text.Json.JsonElement] $Element) {
    switch ($Element.ValueKind) {
        'Object' {
            $fields = [ordered]@{}
            foreach ($property in $Element.EnumerateObject()) {
                if ($fields.Contains($property.Name)) { throw "Duplicate JSON field '$($property.Name)'." }
                $fields.Add($property.Name, (ConvertFrom-WorksheetElement $property.Value))
            }
            $fields
        }
        'String' { $Element.GetString() }
        'Null' { $null }
        default { $Element.Clone() }
    }
}

function Read-Amount($Entry, [string] $Field, [int] $IntegerDigits = 14) {
    if ($null -eq $Entry) { return }

    Assert-Fields $Entry $Field @('amount', 'kind', 'source', 'date', 'basis')
    if ($Entry.amount -isnot [System.Text.Json.JsonElement] -or $Entry.amount.ValueKind -ne 'Number') {
        throw "$Field.amount requires a nonnegative JSON number."
    }
    $literal = $Entry.amount.GetRawText()
    $number = [regex]::Match($literal, '\A([0-9]+)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?\z')
    if (-not $number.Success) { throw "$Field.amount requires a nonnegative JSON number without a leading minus sign." }
    $exponent = 0
    if ($number.Groups[3].Success -and
        -not [int]::TryParse($number.Groups[3].Value, [ref] $exponent)) {
        throw "$Field.amount exponent is out of range."
    }
    $fraction = $number.Groups[2].Value
    $digits = ($number.Groups[1].Value + $fraction).TrimStart('0')
    $scale = [long] $fraction.Length - $exponent
    if ($scale -gt 4 -or ($digits.Length -gt 0 -and $digits.Length - $scale -gt $IntegerDigits)) {
        throw "$Field.amount supports at most $IntegerDigits integer digits and 4 fractional places after expanding the exponent."
    }

    foreach ($key in 'kind', 'source', 'date', 'basis') {
        Assert-Text $Entry[$key] "$Field.$key"
    }
    if ($Entry.kind -cnotin 'synthetic', 'historical', 'estimate', 'actual') {
        throw "$Field.kind must be synthetic, historical, estimate or actual."
    }
    if (-not [DateOnly]::TryParseExact($Entry.date, 'yyyy-MM-dd', [ref]([DateOnly]::MinValue))) {
        throw "$Field.date requires a calendar date in YYYY-MM-DD format."
    }

    $amount = [decimal] 0
    if ($digits.Length -gt 0) { $amount = $Entry.amount.GetDecimal() }
    $Entry.amount = $amount
    $amount
}

$document = [System.Text.Json.JsonDocument]::Parse((Get-Content -LiteralPath $Path -Raw))
try {
    $worksheet = ConvertFrom-WorksheetElement $document.RootElement
} finally {
    $document.Dispose()
}
Assert-Fields $worksheet 'worksheet' @('scenario', 'backends', 'localHourlyLaborRate')
$scenario = $worksheet.scenario
$scenarioFields = 'workload', 'region', 'currency', 'operatingDuty', 'durabilityRetention'
Assert-Fields $scenario 'scenario' $scenarioFields
foreach ($key in $scenarioFields) {
    Assert-Text $scenario[$key] "scenario.$key"
}
if ($scenario.currency -cnotmatch '\A[A-Z]{3}\z') {
    throw 'scenario.currency requires a three-letter uppercase currency code.'
}

$categories = 'compute', 'persistentStorage', 'networkIp', 'networkEgress',
              'networkOther', 'backup', 'logs', 'licensing'
$laborRate = Read-Amount $worksheet.localHourlyLaborRate 'localHourlyLaborRate'

Assert-Fields $worksheet.backends 'backends' @('vm', 'aca')
$results = foreach ($name in 'vm', 'aca') {
    $backend = $worksheet.backends[$name]
    Assert-Fields $backend "backends.$name" @('qualification', 'evidence', 'monthlyCosts', 'monthlyOperatorHours')
    if ($backend.qualification -cnotin 'qualified-equivalent', 'provisional-non-equivalent', 'incomparable') {
        throw "backends.$name.qualification must be qualified-equivalent, provisional-non-equivalent or incomparable."
    }
    Assert-Text $backend.evidence "backends.$name.evidence"

    Assert-Fields $backend.monthlyCosts "backends.$name.monthlyCosts" $categories

    $missing = @()
    $cash = [decimal] 0
    $costs = [ordered]@{}
    foreach ($category in $categories) {
        $entry = $backend.monthlyCosts.$category
        $amount = Read-Amount $entry "backends.$name.monthlyCosts.$category"
        $costs[$category] = $entry
        if ($null -eq $amount) {
            $missing += $category
        } else {
            $cash += $amount
        }
    }
    $hours = Read-Amount $backend.monthlyOperatorHours "backends.$name.monthlyOperatorHours" -IntegerDigits 5

    $budgetUse = switch ($backend.qualification) {
        'qualified-equivalent' { 'operator-attested equivalent scenario' }
        'provisional-non-equivalent' { 'provisional engineering budget only' }
        'incomparable' { 'incomparable inputs only' }
    }
    $cashTotal = $null
    $combinedTotal = $null
    $laborCost = $null
    # Labor is below 10^19, cash is below 8 * 10^14, and the combined
    # coefficient at eight fractional places is below 2 * 10^27 (96 bits).
    if ($null -ne $hours -and $null -ne $laborRate) {
        $laborCost = $hours * $laborRate
    }
    if ($missing.Count -eq 0 -and $backend.qualification -ne 'incomparable') {
        $cashTotal = $cash
        if ($null -ne $laborCost) { $combinedTotal = $cash + $laborCost }
    }

    [ordered]@{
        backend = $name
        qualification = $backend.qualification
        evidence = $backend.evidence
        budgetUse = $budgetUse
        monthlyCosts = $costs
        missingMonthlyCosts = $missing
        monthlyCashTotal = $cashTotal
        monthlyOperatorHours = $backend.monthlyOperatorHours
        monthlyLaborCost = $laborCost
        monthlyCashPlusLaborTotal = $combinedTotal
    }
}

[ordered]@{
    scenario = $scenario
    localHourlyLaborRate = $worksheet.localHourlyLaborRate
    equivalentComparison = @($results | Where-Object {
        $_.qualification -eq 'qualified-equivalent' -and $null -ne $_.monthlyCashTotal
    }).Count -eq 2
    backends = @($results)
} | ConvertTo-Json -Depth 10
