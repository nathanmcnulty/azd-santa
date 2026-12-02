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

function Read-Amount($Entry, [string] $Field) {
    if ($null -eq $Entry) { return }

    Assert-Fields $Entry $Field @('amount', 'kind', 'source', 'date', 'basis')
    if ($Entry.amount -isnot [ValueType] -or $Entry.amount -is [bool] -or
        $Entry.amount -lt 0) {
        throw "$Field.amount requires a nonnegative JSON number."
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

    [decimal] $Entry.amount
}

$worksheet = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json -AsHashtable -DateKind String
Assert-Fields $worksheet 'worksheet' @('scenario', 'backends', 'localHourlyLaborRate')
$scenario = $worksheet.scenario
$scenarioFields = 'workload', 'region', 'currency', 'operatingDuty', 'durabilityRetention'
Assert-Fields $scenario 'scenario' $scenarioFields
foreach ($key in $scenarioFields) {
    Assert-Text $scenario[$key] "scenario.$key"
}
if ($scenario.currency -cnotmatch '^[A-Z]{3}$') {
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
    $hours = Read-Amount $backend.monthlyOperatorHours "backends.$name.monthlyOperatorHours"

    $budgetUse = switch ($backend.qualification) {
        'qualified-equivalent' { 'operator-attested equivalent scenario' }
        'provisional-non-equivalent' { 'provisional engineering budget only' }
        'incomparable' { 'incomparable inputs only' }
    }
    $cashTotal = $null
    $combinedTotal = $null
    $laborCost = $null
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
    equivalentComparison = @($results | Where-Object { $_.qualification -eq 'qualified-equivalent' }).Count -eq 2
    backends = @($results)
} | ConvertTo-Json -Depth 10
