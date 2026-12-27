#Requires -Version 7.6
[CmdletBinding()]
param(
    [string] $Organization,
    [string] $OutputPath
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Santa.Template.psm1') -Force
if (-not $PSBoundParameters.ContainsKey('Organization')) { $Organization = Get-SantaDefaultOrganization }
$parameters = @{ Organization = $Organization }
if ($OutputPath) { $parameters.OutputPath = $OutputPath }
$files = New-SantaProfileSet @parameters
$files | ForEach-Object { Write-Information "Generated: $_" -InformationAction Continue }
