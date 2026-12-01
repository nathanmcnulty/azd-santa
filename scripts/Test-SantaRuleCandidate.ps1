#Requires -Version 7.6
<#
.SYNOPSIS
Verifies the bytes and digest chain of a local Santa 1.1 candidate draft.
.DESCRIPTION
Returns the recomputed candidateId and outputDigest on success and throws on failure.
Verification cannot prove evidenceDigest against source evidence or approve a rule.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$InputPath)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Santa.Candidates.psm1') -Force
Test-SantaRuleCandidate @PSBoundParameters
