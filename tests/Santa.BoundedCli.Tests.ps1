#Requires -Version 7.6
BeforeDiscovery { Import-Module (Join-Path (Split-Path $PSScriptRoot -Parent) 'experiments/server/HttpsEndpoint.psm1') -Force }
Describe 'Bounded cached operator process reader' {
    InModuleScope HttpsEndpoint {
        BeforeAll {
            $script:python = @(Get-Command python -CommandType Application)[0].Source
            $script:processFixture = Join-Path $TestDrive 'ordinary-child.py'
            [IO.File]::WriteAllText($script:processFixture, @'
import os
from pathlib import Path
import sys
import time

pid_file = Path(sys.argv[1])
pending_pid = pid_file.with_suffix(".tmp")
pending_pid.write_text(str(os.getpid()))
pending_pid.replace(pid_file)

# Simulate slow startup before signaling that the workload can run.
time.sleep(float(sys.argv[2]))
pid_file.with_suffix(".ready").touch()
if sys.argv[3] == "overflow":
    for _ in range(50000):
        print("ordinary-test-output", flush=True)
time.sleep(60)
'@)

            function Complete-ProcessFixture {
                param([string]$PidFile, [datetime]$StartedAt)

                if (-not (Test-Path -LiteralPath $PidFile)) { return }
                $childId = [int](Get-Content -LiteralPath $PidFile -Raw)
                $child = Get-Process -Id $childId -ErrorAction SilentlyContinue
                if (-not $child) { return }

                try {
                    if ($child.WaitForExit(1000)) { return }
                    # Hold the handle while checking identity and cleaning up.
                    $null = $child.SafeHandle
                    if ($child.ProcessName -notmatch '^python' -or $child.StartTime -lt $StartedAt.AddSeconds(-1)) {
                        throw 'Unexpected fixture process identity.'
                    }
                    if (-not $child.HasExited) {
                        $child.Kill($true)
                        $child.WaitForExit(3000) | Should -BeTrue -Because 'fallback cleanup must reap the fixture'
                        throw 'The bounded invocation left its fixture process alive.'
                    }
                } finally {
                    $child.Dispose()
                }
            }
        }
        It 'reads real child stdin and both streams without a cloud call' {
            $code='import sys,json;v=sys.stdin.read();sys.stderr.write("bounded");print(json.dumps({"input":v}))'
            $result=Invoke-SantaEndpointProcess -FileName $script:python -Arguments @('-I','-c',$code) -InputText 'ordinary-data' -TimeoutSeconds 5
            ($result | ConvertFrom-Json).input | Should -BeExactly 'ordinary-data'
        }
        It 'forces sensitive CLI settings only in the owned child environment' {
            $keys=@('AZURE_LOGGING_ENABLE_LOG_FILE','AZURE_CORE_COLLECT_TELEMETRY','AZURE_EXTENSION_USE_DYNAMIC_INSTALL','AZURE_AUTO_UPGRADE_ENABLE')
            $before=@{};foreach($key in $keys){$before[$key]=[Environment]::GetEnvironmentVariable($key)}
            try {
                foreach($key in $keys){[Environment]::SetEnvironmentVariable($key,'inherited-unsafe-value','Process')}
                $code='import os,json;print(json.dumps({k:os.getenv(k) for k in ("AZURE_LOGGING_ENABLE_LOG_FILE","AZURE_CORE_COLLECT_TELEMETRY","AZURE_EXTENSION_USE_DYNAMIC_INSTALL","AZURE_AUTO_UPGRADE_ENABLE")}))'
                $result=Invoke-SantaEndpointProcess -FileName $script:python -Arguments @('-I','-c',$code)
                $values=$result|ConvertFrom-Json -AsHashtable
                $values.AZURE_LOGGING_ENABLE_LOG_FILE|Should -BeExactly 'false'
                $values.AZURE_CORE_COLLECT_TELEMETRY|Should -BeExactly 'false'
                $values.AZURE_EXTENSION_USE_DYNAMIC_INSTALL|Should -BeExactly 'no'
                $values.AZURE_AUTO_UPGRADE_ENABLE|Should -BeExactly 'no'
                foreach($key in $keys){[Environment]::GetEnvironmentVariable($key)|Should -BeExactly 'inherited-unsafe-value'}
            } finally {foreach($key in $keys){[Environment]::SetEnvironmentVariable($key,$before[$key],'Process')}}
        }
        It 'enforces a short deadline even when the child has yet to become ready' {
            $watch = [Diagnostics.Stopwatch]::StartNew()
            { Invoke-SantaEndpointProcess -FileName $script:python -Arguments @('-I','-c','import time; time.sleep(30)') -TimeoutSeconds 1 } |
                Should -Throw '*failed*'
            $watch.Stop()
            $watch.Elapsed.TotalSeconds | Should -BeGreaterOrEqual 1
            $watch.Elapsed.TotalSeconds | Should -BeLessThan 8
        }
        It 'kills and reaps its exact timed-out child after delayed startup' {
            $pidFile = Join-Path $TestDrive 'direct.pid'
            $deadline = if ($IsWindows) { 12 } else { 4 }
            $startedAt = Get-Date
            $watch = [Diagnostics.Stopwatch]::StartNew()
            try {
                $arguments = @('-I', $script:processFixture, $pidFile, '1.25', 'timeout')
                { Invoke-SantaEndpointProcess -FileName $script:python -Arguments $arguments -TimeoutSeconds $deadline } |
                    Should -Throw '*failed*'
                $watch.Stop()
                Test-Path -LiteralPath $pidFile | Should -BeTrue -Because 'cleanup must be checked against the recorded PID'
                Test-Path -LiteralPath ([IO.Path]::ChangeExtension($pidFile, '.ready')) |
                    Should -BeTrue -Because 'the direct child must reach the workload after delayed startup'
                $watch.Elapsed.TotalSeconds | Should -BeGreaterOrEqual $deadline
                $watch.Elapsed.TotalSeconds | Should -BeLessThan ($deadline + 6)
            } finally {
                Complete-ProcessFixture -PidFile $pidFile -StartedAt $startedAt
            }
        }
        It 'bounds real stdout and stderr without exposing their contents' -ForEach @(
            @{channel='stdout';count=300000},@{channel='stderr';count=8192}
        ) {
            $code="import sys;sys.$channel.write('sensitive-value'*$count)"
            try { Invoke-SantaEndpointProcess -FileName $script:python -Arguments @('-I','-c',$code) -TimeoutSeconds 5;throw 'Expected failure' }
            catch { $_.Exception.Message | Should -Not -Match 'sensitive-value|Expected failure' }
        }
        It 'rejects nonzero exit and oversized input before output is returned' {
            { Invoke-SantaEndpointProcess -FileName $script:python -Arguments @('-I','-c','import sys;print("private-error");sys.exit(7)') } | Should -Throw '*failed*'
            { Invoke-SantaEndpointProcess -FileName $script:python -Arguments @() -InputText ('x'*262145) } | Should -Throw '*input*'
        }
        It 'keeps argv data separate and preserves JSON empty arrays and false' {
            Mock Get-Command { @([pscustomobject]@{Source='/unused/az'},[pscustomobject]@{Source='/never/second'}) }
            Mock Invoke-SantaEndpointProcess { '[]' }
            $value=Invoke-SantaEndpointAzJson @('deployment','sub','list','--subscription','selected')
            $value.GetType().IsArray | Should -BeTrue;$value.Count | Should -Be 0
            Should -Invoke Invoke-SantaEndpointProcess -Times 1 -Exactly -ParameterFilter { $TimeoutSeconds -eq 30 }
            Mock Invoke-SantaEndpointProcess { 'false' }
            (Invoke-SantaEndpointAzJson @('group','exists')) | Should -BeFalse
        }
        It 'does not expose malformed JSON or process errors' {
            Mock Get-Command { [pscustomobject]@{Source='/unused/az'} }
            Mock Invoke-SantaEndpointProcess { 'sensitive-value' }
            { Invoke-SantaEndpointAzJson @('account','show') } | Should -Throw '*no authentication fallback*'
        }
        It 'accepts an empty successful submission reply only when explicitly requested' {
            Mock Get-Command { [pscustomobject]@{Source='/unused/az'} }
            Mock Invoke-SantaEndpointProcess { '' }
            { Invoke-SantaEndpointAzJson @('account','show') } | Should -Throw
            (Invoke-SantaEndpointAzJson @('deployment','sub','create') -AllowEmpty) | Should -BeNullOrEmpty
        }
        It 'bounds the Windows batch-wrapper <mode> and reaps the descendant after delayed startup' -Skip:(-not $IsWindows) -ForEach @(
            @{ mode = 'overflow'; deadline = 25 }
            @{ mode = 'timeout'; deadline = 15 }
        ) {
            $script:fakeCli = Join-Path $TestDrive "ordinary-cli-$mode.cmd"
            Mock Get-Command { [pscustomobject]@{Source=$script:fakeCli} }
            $pidFile = Join-Path $TestDrive "$mode.pid"
            $command = '"{0}" -I "{1}" "{2}" 3.25 {3}' -f $script:python, $script:processFixture, $pidFile, $mode
            [IO.File]::WriteAllText($script:fakeCli, "@echo off`r`n$command`r`n")

            $startedAt = Get-Date
            $watch = [Diagnostics.Stopwatch]::StartNew()
            try {
                { Invoke-SantaEndpointAzJson @('account','show') -TimeoutSeconds $deadline } |
                    Should -Throw '*failed or is unknown*'
                $watch.Stop()
                Test-Path -LiteralPath $pidFile | Should -BeTrue -Because 'cleanup must be checked against the recorded PID'
                Test-Path -LiteralPath ([IO.Path]::ChangeExtension($pidFile, '.ready')) |
                    Should -BeTrue -Because 'the owned descendant must reach the workload after delayed startup'
                if ($mode -eq 'overflow') {
                    $watch.Elapsed.TotalSeconds | Should -BeLessThan $deadline -Because 'overflow must fail before the deadline'
                } else {
                    $watch.Elapsed.TotalSeconds | Should -BeGreaterOrEqual $deadline
                    $watch.Elapsed.TotalSeconds | Should -BeLessThan ($deadline + 6)
                }
            } finally {
                Complete-ProcessFixture -PidFile $pidFile -StartedAt $startedAt
            }
        }
    }
}
