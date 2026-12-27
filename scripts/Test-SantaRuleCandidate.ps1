#Requires -Version 7.6
<#
.SYNOPSIS
Verifies the bytes and digest chain of a local Santa 1.1 candidate draft.
.DESCRIPTION
Returns the recomputed candidateId and outputDigest on success and throws on failure.
Supply EvidencePath to reproduce the draft from local normalized events in memory.
RawEvidencePath requires EvidencePath and checks explicit local files against distinct raw digests.
ForReview requires EvidencePath and returns draft details within the current UTC review window.
A match adds evidenceMatched and establishes neither provenance nor approval.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$InputPath,
    [ValidateNotNullOrEmpty()][string]$EvidencePath,
    [switch]$ForReview,
    [ValidateNotNullOrEmpty()][string[]]$RawEvidencePath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Santa.Candidates.psm1') -Force
Test-SantaRuleCandidate @PSBoundParameters
