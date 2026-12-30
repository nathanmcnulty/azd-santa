#Requires -Version 7.6
Describe 'Zentral operator overview' {
    BeforeAll {
        $vm = New-Item "$TestDrive/experiments/vm" -ItemType Directory -Force
        $null = New-Item "$TestDrive/zentral" -ItemType Directory
        $status = "$TestDrive/zentral/Status.ps1"
        Copy-Item "$PSScriptRoot/../zentral/Status.ps1" $status
        'param($EnvironmentName) $powerResult' | Set-Content "$vm/Get-SantaPrivateVmStatus.ps1"
        @'
[CmdletBinding(SupportsShouldProcess)]
param($Action,$EnvironmentName,$SourceCidr,$Account,$PrivateDirectory,$OperatorObjectId,[switch]$Portal)
$calls.Add($PSBoundParameters)
if ($Action -eq $fail) { throw 'private-diagnostic' }
if ($Action -eq 'Status') { return $syncResult }
$edgeResult
'@ | Set-Content "$vm/Invoke-SantaZentralServer.ps1"
    }
    BeforeEach {
        $powerResult = @{ Check='verified'; PowerState='running'; Allocation='allocated'; NextStep='Inspect Azure' }
        $edgeResult = @{ action='check'; renewal_due=$false; backup='ready'; certificate_expires_utc='2027-01-01T02:00:00+02:00' }
        $syncResult = @{ State='Completed'; PostflightUtc='2026-12-30T12:15:00.000000Z' }
        $device = @{Account='private-user';PrivateDirectory='private-folder';OperatorObjectId=[guid]::NewGuid()}
        $access = @{ SourceCidr='1.1.1.1/32'; Portal=$true }
        $calls = [Collections.Generic.List[object]]::new()
        $fail = ''
    }
    It 'does not run guest commands for <state>' -ForEach @(
        @{state='stopped';allocation='allocated';estimate=33.50}
        @{state='deallocated';allocation='deallocated';estimate=6.05}
        @{state='unknown';allocation='unknown';estimate=$null}
    ) {
        $powerResult.PowerState = $state
        $powerResult.Allocation = $allocation
        if ($state -eq 'unknown') { $powerResult.Check = 'azure-deployment' }
        $report = & $status school @device @access
        $report.MonthlyExampleUSD | Should -Be $estimate
        $report.HTTPS | Should -Be 'Not checked'
        $calls.Count | Should -Be 0
    }
    It 'reads only VM state by default and previews without guest calls' {
        (& $status school).Allocation | Should -Be 'allocated'
        $null = & $status school @device @access -WhatIf
        $calls.Count | Should -Be 0
    }
    It 'checks the dashboard without an enrollment and surfaces maintenance needs' {
        $edgeResult.backup = 'failed'
        $edgeResult.renewal_due = $true
        $report = & $status school -SourceCidr $access.SourceCidr
        $calls.Action | Should -Be 'CheckPortal'
        $report.CertificateExpiryUTC.Hour | Should -Be 0
        $report.NextStep | Should -Match 'backup failure before renewal'
        $report.MacSync | Should -Be 'Not checked'
    }
    It 'selects the renewal procedure for the active listener' {
        $edgeResult.renewal_due = $true
        (& $status school -SourceCidr $access.SourceCidr).NextStep | Should -Match 'dashboard-only'
        (& $status school @device @access).NextStep | Should -Match 'MaintainSync'
    }
    It 'shows the start time even before the first completed sync' {
        $syncResult = @{ State='Started'; PreflightUtc='2026-12-30T12:10:00.000000Z'; PostflightUtc=$null }
        $report = & $status school @device @access
        $report.LastPreflightUTC | Should -Be $syncResult.PreflightUtc
        $report.LastCompletedUTC | Should -BeNullOrEmpty
    }
    It 'reports Mac history independently from the listener when <failAction> fails' -ForEach @(
        @{failAction='CheckSync';httpsState='Unconfirmed';macState='Completed'}
        @{failAction='Status';httpsState='Listener verified';macState='Unconfirmed'}
        @{failAction='neither';httpsState='Listener verified';macState='Completed'}
    ) {
        $fail = $failAction
        $report = & $status school @device @access
        $calls.Action | Should -Be @('CheckSync','Status')
        $calls[0].Portal | Should -BeTrue
        $calls[1].ContainsKey('SourceCidr') | Should -BeFalse
        $report.HTTPS | Should -Be $httpsState
        $report.MacSync | Should -Be $macState
        if ($macState -eq 'Completed') { $report.LastCompletedUTC | Should -Be $syncResult.PostflightUtc }
        ($report | ConvertTo-Json) | Should -Not -Match 'private-'
    }
}
