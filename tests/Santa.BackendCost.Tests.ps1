#Requires -Version 7.6
BeforeAll {
    $toolDir = Join-Path $PSScriptRoot '../tools/sync_spike'
    $validator = Join-Path $toolDir 'Compare-BackendCost.ps1'
    $examplePath = Join-Path $toolDir 'backend-cost.example.json'

    function Invoke-Worksheet($Worksheet) {
        $inputPath = Join-Path $TestDrive 'worksheet.json'
        $Worksheet | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $inputPath
        & $validator -Path $inputPath | ConvertFrom-Json -AsHashtable -DateKind String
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

    It 'rejects per-backend overrides to the shared scenario' {
        $aca.region = 'eastus'
        { Invoke-Worksheet $worksheet } | Should -Throw '*backends.aca.region*'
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
