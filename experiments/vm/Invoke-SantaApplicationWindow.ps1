#Requires -Version 7.6
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', DefaultParameterSetName = 'Open')]
param(
    [Parameter(Mandatory)][ValidatePattern('^[a-z0-9-]{2,32}$')][string]$EnvironmentName,
    [Parameter(Mandatory, ParameterSetName = 'Open')][string]$SourceIPv4,
    [Parameter(ParameterSetName = 'Open')][ValidateRange(120,1800)][int]$Seconds,
    [Parameter(Mandatory, ParameterSetName = 'Close')][string]$CloseAttempt
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'PrivateVmInstall.psm1') -Force
Invoke-PrivateVmApplicationWindow @PSBoundParameters
