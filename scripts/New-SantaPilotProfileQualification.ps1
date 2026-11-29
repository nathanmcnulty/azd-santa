#Requires -Version 7.6
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ProviderProfilePath,
    [Parameter(Mandatory)][string]$ReviewEvidencePath,
    [Parameter(Mandatory)][string]$QualificationPath,
    [string]$DeploymentBindingPath
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$provider = Import-Module (Join-Path $PSScriptRoot 'Santa.ProviderPlan.psm1') -PassThru -Force
$revision = Import-Module (Join-Path $root 'experiments/server/PilotRevision.psm1') -PassThru
$private = Import-Module (Join-Path $root 'experiments/server/SealedSetup.psm1') -PassThru -Force
try {
    $qualification = & $provider {
        param($profilePath, $reviewPath, $repo, $bindingPath, $revisionModule)
        $profile = Read-SantaPlanInput $profilePath
        $review = Read-SantaPlanInput $reviewPath
        $baseline = Read-SantaPlanInput (Join-Path $repo 'profiles/generated/40-configuration.mobileconfig')
        $settings = Get-SantaPlanPayload (ConvertFrom-SantaPlanPlist $profile.text)
        $header = $settings['SyncExtraHeaders']['Zentral-Authorization']
        if ($settings['ClientMode'] -ne 1 -or $header -isnot [string] -or $header -cnotmatch '\ABearer [A-Za-z0-9]{64}\z') {
            throw 'Expected the private Monitor provider export.'
        }
        $client = Get-Content -LiteralPath (Join-Path $repo 'package/santa.lock.json') -Raw | ConvertFrom-Json
        $bindingJson = if ($bindingPath) { (Read-SantaPlanInput $bindingPath).text }
        $server = & $revisionModule { param($json, $url) Get-SantaPilotProfileRevision $json $url } $bindingJson $settings['SyncBaseURL']
        @{
            contract = @{
                schemaVersion = '1.0'
                clientVersion = $client.package.packageVersion
                clientSourceCommit = $client.release.sourceCommit
                providerRevision = $server
                protocol = 'public-v1-json'
                authMode = 'header-token'
                authHeaderName = 'Zentral-Authorization'
                secretReferenceId = 'private-pilot-' + $profile.sha256.Substring(0, 16)
                profileSha256 = $profile.sha256
                baselineSha256 = $baseline.sha256
                reviewEvidenceSha256 = $review.sha256
                evidenceKind = 'offline-source-review'
                configurationDisposition = 'replace-owned-preserve-baseline'
            }
            credentialFingerprint = [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData(
                [Text.Encoding]::ASCII.GetBytes($header.Substring(7))))
        }
    } $ProviderProfilePath $ReviewEvidencePath $root $DeploymentBindingPath $revision
    $output = [IO.Path]::GetFullPath($QualificationPath)
    $bytes = [Text.Encoding]::UTF8.GetBytes(($qualification.contract | ConvertTo-Json -Depth 4 -Compress))
    & $private {param($p,$b) Write-SantaPrivateBytes $p $b} $output $bytes
    [pscustomobject]@{
        qualificationPath = $output
        providerProfileSha256 = $qualification.contract.profileSha256
        credentialFingerprint = $qualification.credentialFingerprint
        nativeAcceptance = $false
    }
} catch { throw 'Could not bind the reviewed private Monitor profile. Verify the local input and output paths.' }
