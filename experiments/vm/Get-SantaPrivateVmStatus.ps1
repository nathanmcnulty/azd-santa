#Requires -Version 7.6
[CmdletBinding()]
param([Parameter(Mandatory)][string]$EnvironmentName)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'PrivateVmInstall.psm1') -Force
Get-PrivateVmStatus -EnvironmentName $EnvironmentName
