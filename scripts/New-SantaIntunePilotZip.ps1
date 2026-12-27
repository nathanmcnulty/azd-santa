#Requires -Version 7.6
[CmdletBinding()]
param(
    [string] $Revision = 'HEAD',
    [ValidatePattern('\A[a-zA-Z0-9][a-zA-Z0-9-]*\.zip\z')]
    [string] $Name
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

$root = Split-Path -Parent $PSScriptRoot
$gitOptions = @('--no-lazy-fetch', '--no-replace-objects', '-C', $root)
$commit = & git @gitOptions rev-parse --verify --end-of-options "${Revision}^{commit}"
if (-not $Name) { $Name = "santa-intune-pilot-$($commit.Substring(0, 12)).zip" }

$lockPath = 'package/santa.lock.json'
$lockSchema = Join-Path $root 'schemas/santa-lock.schema.json'
$lockRaw = (& git @gitOptions show "${commit}:${lockPath}") -join "`n"
if (-not (Test-Json -Json $lockRaw -SchemaFile $lockSchema)) {
    throw 'The selected release lock does not satisfy the lock schema.'
}
$lock = $lockRaw | ConvertFrom-Json
$tag = $lock.release.tag
$asset = $lock.package.assetName
if ($tag -cnotmatch '\A[a-zA-Z0-9]+(?:[._-][a-zA-Z0-9]+)*\z' -or
    $asset -cnotmatch '\Asanta-[a-zA-Z0-9]+(?:[._-][a-zA-Z0-9]+)*\.pkg\z') {
    throw 'The release lock must specify a simple release tag and Santa PKG basename.'
}
$package = "package/vendor/$asset"
$receipt = "package/verification/santa-$tag.json"
$files = @(
    'LICENSE'
    'THIRD_PARTY_NOTICES.md'
    $lockPath
    'package/vendor/README.md'
    $package
    $receipt
    'profiles/generated/40-configuration.mobileconfig'
    'profiles/manifests/baseline.json'
    'profiles/templates/configuration.mobileconfig.tmpl'
    'profiles/templates/notifications.mobileconfig.tmpl'
    'profiles/templates/service-management.mobileconfig.tmpl'
    'profiles/templates/system-extension.mobileconfig.tmpl'
    'profiles/templates/tcc.mobileconfig.tmpl'
    'schemas/intune-profile-receipt.schema.json'
    'schemas/intune-profile-status.schema.json'
    'schemas/package-verification.schema.json'
    'schemas/provider-plan-qualification.schema.json'
    'schemas/santa-lock.schema.json'
    'scripts/Get-SantaIntuneAppStatus.ps1'
    'scripts/Get-SantaIntuneProfileStatus.ps1'
    'scripts/Invoke-SantaIntunePackage.ps1'
    'scripts/Invoke-SantaIntuneProfiles.ps1'
    'scripts/Santa.GraphReadContext.psm1'
    'scripts/Santa.ProviderPlan.psm1'
    'scripts/Santa.Template.psm1'
    'scripts/Test-SantaEndpoint.sh'
    "third_party/santa-$tag/LICENSE.txt"
    "third_party/santa-$tag/ThirdPartyLicenses.txt"
)
$guideSource = 'docs/deployment.md'
$blobs = @{}
foreach ($path in ($files + $guideSource)) {
    $entry = & git @gitOptions ls-tree $commit -- $path
    if ($entry -cnotmatch ('^100(?:644|755) blob ([0-9a-f]+)\t' + [regex]::Escape($path) + '$')) {
        throw "Expected a tracked regular file at '$path' in $commit."
    }
    $blobs[$path] = $Matches[1]
}

$deployment = (& git @gitOptions show "${commit}:${guideSource}") -join "`n"
$section = [regex]::Match($deployment, '(?ms)^## Intune-only Monitor pilot\n.*?(?=^## |\z)')
if (-not $section.Success) { throw "Intune-only Monitor pilot heading missing from $guideSource." }
$guide = @"
# Santa Intune-only pilot

Source commit $commit.

Run the pilot commands from the folder containing this guide.

$($section.Value.TrimEnd())
"@

$out = Join-Path $root 'out'
$outputDirectory = [IO.Directory]::CreateDirectory($out)
if ($outputDirectory.Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw "Output directory must not be a link: $out"
}
$destination = Join-Path $out $Name
if (Test-Path -LiteralPath $destination) { throw "Output already exists: $destination" }

$scratch = Join-Path $out ("pilot-build-" + [guid]::NewGuid().ToString('N'))
if ($IsWindows) {
    [void][IO.Directory]::CreateDirectory($scratch)
} else {
    [void][IO.Directory]::CreateDirectory($scratch, [IO.UnixFileMode]'UserRead, UserWrite, UserExecute')
}
try {
    $zip = Join-Path $scratch 'pilot.zip'
    $blob = Join-Path $scratch 'blob'
    $timestamp = [DateTimeOffset]::new(1980, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
    $archive = [IO.Compression.ZipFile]::Open($zip, 'Create')
    try {
        foreach ($path in $files) {
            # PowerShell 7.6 preserves native stdout bytes when redirecting directly to a file.
            & git @gitOptions cat-file blob $blobs[$path] > $blob
            $entry = $archive.CreateEntry($path)
            $entry.LastWriteTime = $timestamp
            $source = [IO.File]::OpenRead($blob)
            try {
                $stream = $entry.Open()
                try { $source.CopyTo($stream) } finally { $stream.Dispose() }
            } finally { $source.Dispose() }
        }
        $entry = $archive.CreateEntry('START-HERE.md')
        $entry.LastWriteTime = $timestamp
        $writer = [IO.StreamWriter]::new($entry.Open())
        try { $writer.Write(($guide -replace '\r\n', "`n") + "`n") } finally { $writer.Dispose() }
    } finally { $archive.Dispose() }

    # Use the checkout's validator and schema with only the ZIP's lock, receipt and PKG.
    $validation = Join-Path $scratch 'validation'
    $archive = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        foreach ($path in $lockPath, $package, $receipt) {
            $extracted = Join-Path $validation $path
            [void][IO.Directory]::CreateDirectory((Split-Path -Parent $extracted))
            [IO.Compression.ZipFileExtensions]::ExtractToFile($archive.GetEntry($path), $extracted)
        }
    } finally { $archive.Dispose() }
    if (((Get-Content -LiteralPath (Join-Path $validation $lockPath)) -join "`n") -cne $lockRaw) {
        throw 'The archived lock differs from the validated release lock.'
    }
    foreach ($path in 'scripts/Santa.Template.psm1', 'schemas/package-verification.schema.json') {
        $validatorFile = Join-Path $validation $path
        [void][IO.Directory]::CreateDirectory((Split-Path -Parent $validatorFile))
        Copy-Item -LiteralPath (Join-Path $root $path) -Destination $validatorFile
    }
    $template = Import-Module (Join-Path $validation 'scripts/Santa.Template.psm1') -PassThru -Scope Local
    try {
        Test-SantaPackageVerificationReceipt -Path (Join-Path $validation $receipt) -PackagePath (Join-Path $validation $package) | Out-Null
    } finally { Remove-Module -ModuleInfo $template }

    $sha256 = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::Move($zip, $destination)
} finally {
    Remove-Item -LiteralPath $scratch -Recurse -Force
}
[pscustomobject]@{ Path = $destination; SHA256 = $sha256; Commit = $commit }
