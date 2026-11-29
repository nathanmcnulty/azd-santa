#Requires -Version 7.6
Describe 'Windows Santa recovery recipient export' -Skip:(-not $IsWindows) {
    BeforeAll {
        $export = Join-Path $PSScriptRoot '../experiments/server/Export-SantaRecoveryRecipient.ps1'
        $key = [Security.Cryptography.RSA]::Create(3072)
        $purpose = 'Santa Windows recovery key test'
        $phrase = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)) + 'é'
        $python = (Get-Command python -CommandType Application -TotalCount 1 -ErrorAction Stop).Source
        $passphrase = ConvertTo-SecureString $phrase -AsPlainText -Force
        $protectedPath = Join-Path $TestDrive 'recipient.dpapi'
        $privateKey = $key.ExportPkcs8PrivateKey()
        try {
            $protected = [Security.Cryptography.ProtectedData]::Protect(
                $privateKey, [Text.Encoding]::UTF8.GetBytes($purpose), 'CurrentUser')
            [IO.File]::WriteAllBytes($protectedPath, $protected)
            $publicPath = Join-Path $TestDrive 'recipient.spki'
            [IO.File]::WriteAllBytes($publicPath, $key.ExportSubjectPublicKeyInfo())
            $fingerprint = (Get-FileHash -LiteralPath $publicPath).Hash.ToLowerInvariant()
        } finally {
            [Array]::Clear($privateKey)
            $key.Dispose()
        }
        $sealedPath = Join-Path $TestDrive 'fixture.sealed'
        $seal = @'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import test_restore_cipher as fixture

case = fixture.Authentication()
case.public = Path(sys.argv[2]).read_bytes()
Path(sys.argv[3]).write_bytes(case.sealed())
'@
        & $python -I -B -c $seal $PSScriptRoot $publicPath $sealedPath
        $LASTEXITCODE | Should -Be 0
        $sealedDigest = (Get-FileHash -LiteralPath $sealedPath).Hash.ToLowerInvariant()
        $sealedSize = (Get-Item -LiteralPath $sealedPath).Length

        function Invoke-FixtureRecovery($Code, $KeyPath, $InputPhrase) {
            $start = [Diagnostics.ProcessStartInfo]::new($python)
            $start.UseShellExecute = $false
            $start.RedirectStandardInput = $true
            $start.RedirectStandardOutput = $true
            $start.RedirectStandardError = $true
            $start.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
            foreach ($argument in @('-I', '-B', '-c', $Code, $PSScriptRoot, $KeyPath, $sealedPath, $sealedDigest, $sealedSize)) {
                $start.ArgumentList.Add([string]$argument)
            }
            $bytes = [Text.Encoding]::UTF8.GetBytes($InputPhrase)
            try {
                if ($bytes.Length -gt 128) { throw 'Fixture input exceeds pipe bound.' }
                $process = [Diagnostics.Process]::Start($start)
                try {
                    $stdout = $process.StandardOutput.ReadToEndAsync()
                    $stderr = $process.StandardError.ReadToEndAsync()
                    $process.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
                    $process.StandardInput.Close()
                    if (-not $process.WaitForExit(30000)) {
                        $process.Kill()
                        throw 'Fixture recovery process timed out.'
                    }
                    @{
                        ExitCode = $process.ExitCode
                        Output = $stdout.GetAwaiter().GetResult()
                        HasErrorOutput = $stderr.GetAwaiter().GetResult().Length -ne 0
                    }
                } finally {
                    $process.Dispose()
                }
            } finally {
                [Array]::Clear($bytes)
            }
        }

        $parameters = @{
            ProtectedKeyPath = $protectedPath
            ProtectionPurpose = $purpose
            RecipientSha256 = $fingerprint
            Passphrase = $passphrase
        }
    }

    AfterAll {
        if ($null -ne $passphrase) { $passphrase.Dispose() }
    }

    It 'authenticates sealed backup bytes with the Windows export in the existing Python crypto path' {
        $destination = Join-Path $TestDrive 'recovery.pkcs8'
        $receipt = & $export @parameters -OutputPath $destination
        $receipt.scope | Should -Be 'azd-santa-portable-recipient-key-v1'
        $receipt.recipient_sha256 | Should -BeExactly $fingerprint
        (Get-FileHash -LiteralPath $destination).Hash.ToLowerInvariant() | Should -BeExactly $receipt.encrypted_key_sha256
        $code = @'
import json
import sys
from pathlib import Path
from cryptography.hazmat.primitives import serialization
sys.path.insert(0, sys.argv[1])
import test_restore_cipher as fixture

encrypted = Path(sys.argv[2]).read_bytes()
try:
    serialization.load_der_private_key(encrypted, password=None)
except TypeError:
    pass
else:
    raise AssertionError('Expected an encrypted private key')

password = sys.stdin.buffer.read(129)
if not 0 < len(password) <= 128:
    raise ValueError('Invalid fixture input length')
try:
    key = serialization.load_der_private_key(encrypted, password=password)
except ValueError:
    sys.exit(3)

with Path(sys.argv[3]).open('rb') as sealed:
    report = fixture.restore.authenticate(sealed, int(sys.argv[5]), sys.argv[4], key)
print(json.dumps(report))
'@
        $recovered = Invoke-FixtureRecovery $code $destination $phrase
        $recovered.ExitCode | Should -Be 0
        $recovered.HasErrorOutput | Should -BeFalse
        $report = $recovered.Output | ConvertFrom-Json
        $report.ciphertext_sha256 | Should -BeExactly $sealedDigest
        $report.ciphertext_bytes | Should -Be $sealedSize
        $report.recipient_sha256 | Should -BeExactly $fingerprint
        $report.plaintext_released | Should -BeFalse
        $rejected = Invoke-FixtureRecovery $code $destination ('wrong-' + $phrase)
        $rejected.ExitCode | Should -Be 3
        $rejected.Output | Should -BeNullOrEmpty
        $rejected.HasErrorOutput | Should -BeFalse

        $original = (Get-FileHash -LiteralPath $destination).Hash
        { & $export @parameters -OutputPath $destination } | Should -Throw '*new output file*'
        (Get-FileHash -LiteralPath $destination).Hash | Should -BeExactly $original
    }

    It 'leaves protected keys and output paths untouched in WhatIf and on a fingerprint mismatch' {
        $destination = Join-Path $TestDrive 'rejected.pkcs8'
        $original = (Get-FileHash -LiteralPath $protectedPath).Hash
        & $export @parameters -OutputPath $destination -WhatIf
        $bad = $parameters.Clone()
        $bad.RecipientSha256 = '0' * 64
        { & $export @bad -OutputPath $destination } | Should -Throw '*does not match*'
        Test-Path -LiteralPath $destination | Should -BeFalse
        (Get-FileHash -LiteralPath $protectedPath).Hash | Should -BeExactly $original
        @(Get-ChildItem -LiteralPath $TestDrive -Force -Filter '.santa-recipient-*').Count | Should -Be 0
    }
}
