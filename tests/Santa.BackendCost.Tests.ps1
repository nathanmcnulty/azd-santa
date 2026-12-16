#Requires -Version 7.6
BeforeAll {
    $toolDir = Join-Path $PSScriptRoot '../tools/sync_spike'
    $validator = Join-Path $toolDir 'Compare-BackendCost.ps1'
    $examplePath = Join-Path $toolDir 'backend-cost.example.json'

    function Invoke-RawWorksheet([string] $Json) {
        $inputPath = Join-Path $TestDrive 'worksheet.json'
        Set-Content -LiteralPath $inputPath -Value $Json
        & $validator -Path $inputPath
    }

    function Invoke-Worksheet($Worksheet) {
        Invoke-RawWorksheet ($Worksheet | ConvertTo-Json -Depth 10) |
            ConvertFrom-Json -AsHashtable -DateKind String
    }
}

Describe 'Offline backend cost worksheet' {
    BeforeEach {
        $worksheet = Get-Content -LiteralPath $examplePath -Raw | ConvertFrom-Json -AsHashtable -DateKind String
        $vm = $worksheet.backends.vm
        $aca = $worksheet.backends.aca
        $entry = $vm.monthlyCosts.compute.Clone()
        $amounts = 30.10, 5.25, 3.50, 0.15, 0, 4, 2, 1
        $i = 0
        foreach ($key in @($vm.monthlyCosts.Keys)) {
            $vm.monthlyCosts[$key] = $entry.Clone()
            $vm.monthlyCosts[$key].amount = $amounts[$i++]
        }
        $aca.monthlyCosts = $vm.monthlyCosts.Clone()
        $aca.monthlyOperatorHours = $vm.monthlyOperatorHours.Clone()
    }

    It 'reports itemized cash and labor totals and preserves deliberate zero provenance' {
        $vm.qualification = $aca.qualification = 'qualified-equivalent'
        $result = Invoke-Worksheet $worksheet
        $result.equivalentComparison | Should -BeTrue
        $report = $result.backends[0]
        $report.monthlyCashTotal | Should -Be 46
        $report.monthlyLaborCost | Should -Be 140
        $report.monthlyCashPlusLaborTotal | Should -Be 186
        $report.monthlyCosts.networkOther.amount | Should -Be 0
        $report.monthlyCosts.networkOther.source | Should -Be $entry.source
        $report.missingMonthlyCosts.Count | Should -Be 0
    }

    It 'leaves a missing or null cost unknown and withholds cash and combined totals' {
        $vm.monthlyCosts.Remove('networkIp')
        $vm.monthlyCosts.backup = $null
        $report = (Invoke-Worksheet $worksheet).backends[0]
        ($report.missingMonthlyCosts -join ',') | Should -Be 'networkIp,backup'
        $report.monthlyCashTotal | Should -BeNullOrEmpty
        $report.monthlyCashPlusLaborTotal | Should -BeNullOrEmpty
    }

    It 'requires both qualified cash totals even when labor is optional' {
        $vm.qualification = $aca.qualification = 'qualified-equivalent'
        $worksheet.Remove('localHourlyLaborRate')
        foreach ($key in @($aca.monthlyCosts.Keys)) {
            $aca.monthlyCosts[$key] = $entry.Clone()
            $aca.monthlyCosts[$key].amount = 0
        }
        $result = Invoke-Worksheet $worksheet
        $result.backends[1].monthlyCashTotal | Should -Be 0
        $result.equivalentComparison | Should -BeTrue
        $aca.monthlyCosts.backup = $null
        $result = Invoke-Worksheet $worksheet
        $result.backends[0].monthlyCashTotal | Should -Be 46
        $result.backends[1].monthlyCashTotal | Should -BeNullOrEmpty
        $result.equivalentComparison | Should -BeFalse
    }

    It 'keeps effort visible when the optional rate is absent' {
        $worksheet.Remove('localHourlyLaborRate')
        $report = (Invoke-Worksheet $worksheet).backends[0]
        $report.monthlyCashTotal | Should -Be 46
        $report.monthlyOperatorHours.amount | Should -Be 3.5
        $report.monthlyLaborCost | Should -BeNullOrEmpty
        $report.monthlyCashPlusLaborTotal | Should -BeNullOrEmpty
    }

    It 'keeps unknown effort distinct from a deliberate zero hourly rate' {
        $vm.monthlyOperatorHours = $null
        $worksheet.localHourlyLaborRate.amount = 0
        $result = Invoke-Worksheet $worksheet
        $result.backends[0].monthlyCashPlusLaborTotal | Should -BeNullOrEmpty
        $result.backends[1].monthlyLaborCost | Should -Be 0
        $result.backends[1].monthlyCashPlusLaborTotal | Should -Be 46
    }

    It 'labels a complete ACA budget provisional and suppresses incomparable totals' {
        $vm.qualification = 'qualified-equivalent'
        $result = Invoke-Worksheet $worksheet
        $result.equivalentComparison | Should -BeFalse
        $result.backends[1].budgetUse | Should -Be 'provisional engineering budget only'
        $result.backends[1].monthlyCashTotal | Should -Be 46

        $aca.qualification = 'incomparable'
        $result = Invoke-Worksheet $worksheet
        $result.equivalentComparison | Should -BeFalse
        $result.backends[1].monthlyCashTotal | Should -BeNullOrEmpty
        $result.backends[1].monthlyCashPlusLaborTotal | Should -BeNullOrEmpty
    }

    It 'rejects a zero missing provenance and dates outside the calendar' {
        $vm.monthlyCosts.networkOther.source = ''
        { Invoke-Worksheet $worksheet } | Should -Throw '*networkOther.source*'
        $vm.monthlyCosts.networkOther.source = 'Synthetic source'
        $vm.monthlyCosts.networkOther.date = '2026-02-30'
        { Invoke-Worksheet $worksheet } | Should -Throw '*networkOther.date*'
    }

    It 'rejects a trailing newline in the currency code' {
        $worksheet.scenario.currency = "USD`n"
        { Invoke-Worksheet $worksheet } | Should -Throw '*scenario.currency*'
    }

    It 'rejects per-backend overrides to the shared scenario' {
        $aca.region = 'eastus'
        { Invoke-Worksheet $worksheet } | Should -Throw '*backends.aca.region*'
    }

    It 'preserves a large exact literal and supports an explicit zero in exponent notation' {
        foreach ($key in @($vm.monthlyCosts.Keys)) {
            $vm.monthlyCosts[$key].amount = '__ZERO__'
        }
        $vm.monthlyCosts.compute.amount = '__COMPUTE__'
        $json = ($worksheet | ConvertTo-Json -Depth 10).Replace('"__COMPUTE__"', '12345678901234.56').Replace('"__ZERO__"', '0e-4')
        $report = Invoke-RawWorksheet $json
        $report | Should -Match '"amount": 12345678901234\.56[,\r\n]'
        $report | Should -Match '"monthlyCashTotal": 12345678901234\.56[,\r\n]'
        $report | Should -Match '"amount": 0(?:\.0+)?[,\r\n]'
    }

    It 'rejects literal <Literal> before conversion can round or underflow it' -TestCases @(
        @{ Literal = '1e-400' }
        @{ Literal = '1.23000' }
        @{ Literal = '123000e-5' }
        @{ Literal = '0.00000' }
        @{ Literal = '100000000000000' }
        @{ Literal = '100000000000000.0000' }
    ) {
        param($Literal)
        $vm.monthlyCosts.compute.amount = '__COMPUTE__'
        $json = ($worksheet | ConvertTo-Json -Depth 10).Replace('"__COMPUTE__"', $Literal)
        { Invoke-RawWorksheet $json } | Should -Throw '*compute.amount supports at most 14 integer digits and 4 fractional places*'
    }

    It 'rejects both literal operands of the formerly underflowing labor product' {
        $vm.monthlyOperatorHours.amount = '__HOURS__'
        $worksheet.localHourlyLaborRate.amount = '__RATE__'
        $json = $worksheet | ConvertTo-Json -Depth 10
        { Invoke-RawWorksheet ($json.Replace('"__HOURS__"', '1e-20').Replace('"__RATE__"', '1e-10')) } |
            Should -Throw '*localHourlyLaborRate.amount supports at most*'
        { Invoke-RawWorksheet ($json.Replace('"__HOURS__"', '1e-20').Replace('"__RATE__"', '1')) } |
            Should -Throw '*monthlyOperatorHours.amount supports at most*'
    }

    It 'reports exact cash and labor arithmetic at the numeric bounds' {
        foreach ($key in @($vm.monthlyCosts.Keys)) {
            $vm.monthlyCosts[$key].amount = '__CASH__'
        }
        $vm.monthlyOperatorHours.amount = '__HOURS__'
        $worksheet.localHourlyLaborRate.amount = '__CASH__'
        $json = ($worksheet | ConvertTo-Json -Depth 10).Replace('"__CASH__"', '999999999999999999e-4').Replace('"__HOURS__"', '99999.9999')
        $report = Invoke-RawWorksheet $json
        $report | Should -Match '"monthlyCashTotal": 799999999999999\.9992[,\r\n]'
        $report | Should -Match '"monthlyLaborCost": 9999999989999999990\.00000001[,\r\n]'
        $report | Should -Match '"monthlyCashPlusLaborTotal": 10000799989999999989\.99920001[,\r\n]'
    }

    It 'accepts the checked-in synthetic example with no complete backend total' {
        $result = & $validator -Path $examplePath | ConvertFrom-Json -AsHashtable
        $result.equivalentComparison | Should -BeFalse
        foreach ($report in $result.backends) {
            $report.monthlyCashTotal | Should -BeNullOrEmpty
            $report.monthlyCashPlusLaborTotal | Should -BeNullOrEmpty
        }
    }
}
