#Requires -Version 7.6
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $ProfilePath,
    [Parameter(Mandatory)][string] $ExpectedTenantHost
)
$ErrorActionPreference = 'Stop'
# XML/UTF-8 parser errors may contain input text even when caught. Keep the
# original error records in a separate runspace and return only fixed codes.
$worker = [PowerShell]::Create()
try {
    $null = $worker.AddScript({
        param($ModulePath, $ProfilePath, $ExpectedTenantHost)
        $ErrorActionPreference = 'Stop'
        try {
            $module = Import-Module -Name $ModulePath -PassThru
            $result = & $module {
                param($Path, $TenantHost)
                Get-SantaWorkshopProfileInspection -ProfilePath $Path -ExpectedTenantHost $TenantHost
            } $ProfilePath $ExpectedTenantHost
            [pscustomobject]@{ result = $result; errorCode = $null }
        } catch {
            $code = $_.Exception.Message
            if ($code -cnotmatch '\ASantaWorkshop\.[A-Za-z]+\z') { $code = 'SantaWorkshop.ProfileUnreadableOrMalformed' }
            [pscustomobject]@{ result = $null; errorCode = $code }
        }
    }).AddArgument((Join-Path $PSScriptRoot 'Santa.ProviderPlan.psm1')).AddArgument($ProfilePath).AddArgument($ExpectedTenantHost)
    $response = $worker.Invoke()
    if ($response.Count -ne 1) { throw 'SantaWorkshop.ProfileUnreadableOrMalformed' }
    if ($response[0].errorCode) { throw $response[0].errorCode }
    $response[0].result | ConvertTo-Json -Depth 4
} finally { $worker.Dispose() }
