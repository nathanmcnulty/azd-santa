#Requires -Version 7.6
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $ProfilePath,
    [Parameter(Mandatory)][string] $ExpectedTenantHost
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Santa.ProviderPlan.psm1')
Get-SantaWorkshopProfileInspection @PSBoundParameters | ConvertTo-Json -Depth 4
