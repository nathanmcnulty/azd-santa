#Requires -Version 7.6
Describe 'Santa maintenance alerts' -Skip:(!$IsLinux) {
    BeforeAll {
        $scriptPath = Join-Path $TestDrive 'Set-SantaMaintenance.ps1'
        $config = Join-Path $TestDrive '.config/azd-santa/azd-santa-maintain-demo.json'
        $null = New-Item -ItemType Directory -Path (Split-Path $config) -Force
        $source = Get-Content "$PSScriptRoot/../experiments/vm/Set-SantaMaintenance.ps1" -Raw
        $source.Replace('$HOME','$TestDrive').Replace('/usr/bin/logger','Write-TestAlert').Replace('/usr/sbin/sendmail','Send-TestMail') |
            Set-Content $scriptPath
        'throw "Private error details"' | Set-Content "$TestDrive/Invoke-SantaZentralServer.ps1"
        function Write-TestAlert { $capture.alert = $args -join ' '; $script:LASTEXITCODE = 0 }
        function Send-TestMail { $capture.mail = $input | Out-String; $script:LASTEXITCODE = 0 }
    }
    BeforeEach {
        $capture = @{alert=""; mail=""}
        function Set-TestDestination($Value) {
            @{EnvironmentName='demo';Notify=$Value} | ConvertTo-Json | Set-Content $config
            [IO.File]::SetUnixFileMode($config,384)
        }
    }
    It 'logs a redacted failure only when selected' {
        Set-TestDestination journal
        { & $scriptPath -EnvironmentName demo -Action Run -Confirm:$false } | Should -Throw '*submitted to the system log*'
        $capture.alert | Should -Match 'user.err -t azd-santa Santa maintenance failed for demo'
        $capture.alert | Should -Not -Match 'Private error'
        $capture.mail | Should -BeNullOrEmpty
    }
    It 'keeps existing email alerts' {
        Set-TestDestination 'admin@example.org'
        { & $scriptPath -EnvironmentName demo -Action Run -Confirm:$false } | Should -Throw '*local mail service*'
        $capture.mail | Should -Match 'To: admin@example.org'
        $capture.alert | Should -BeNullOrEmpty
    }
    It 'passes the scheduled portal selection to maintenance (<mode>)' -ForEach @(
        @{mode='legacy';expected=$false}, @{mode='enabled';expected=$true}
    ) {
        $settings = @{EnvironmentName='demo';Notify='journal'}
        if ($mode -eq 'enabled') { $settings.Portal=$true }
        $settings | ConvertTo-Json | Set-Content $config
        [IO.File]::SetUnixFileMode($config,384)
        $stub = "$TestDrive/Invoke-SantaZentralServer.ps1"
        try {
            'param([switch]$Portal) $capture.portal=$Portal.IsPresent; @{action="check"}' | Set-Content $stub
            $null = & $scriptPath -EnvironmentName demo -Action Run -Confirm:$false
            $capture.portal | Should -Be $expected
        } finally { 'throw "Private error details"' | Set-Content $stub }
    }
    It 'rejects unknown destinations' {
        Set-TestDestination 'other'
        { & $scriptPath -EnvironmentName demo -Action Run -Confirm:$false } | Should -Throw '*Invalid maintenance settings*'
        $capture.alert + $capture.mail | Should -BeNullOrEmpty
    }
}
