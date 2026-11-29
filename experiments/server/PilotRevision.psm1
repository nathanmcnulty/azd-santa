#Requires -Version 7.6
# The existing default and one immutable, separately qualified successor.
function Get-SantaPilotRevision {
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Binding)
    $path = Join-Path $PSScriptRoot 'zentral-source.lock.json'
    $baseline = (Get-Content -LiteralPath $path -Raw | ConvertFrom-Json).commit
    $pair = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../zentral-forward/pair.lock.json') -Raw | ConvertFrom-Json
    if ($pair.baseline.commit -cne $baseline -or $pair.target.qualifiedImageId -cnotmatch '^sha256:[a-f0-9]{64}$') {
        throw 'Reviewed Santa revision pair differs from the baseline.'
    }
    if ($Binding['ImageId'] -ceq $pair.target.qualifiedImageId) { return [string]$pair.target.commit }
    return [string]$baseline
}
function Get-SantaPilotProfileRevision {
    param([string]$BindingJson, [Parameter(Mandatory)][string]$SyncUrl, [string]$TenantId)
    if (-not $BindingJson) { return Get-SantaPilotRevision @{} }
    $binding = ConvertFrom-Json -InputObject $BindingJson -AsHashtable -DateKind String
    $transport = Import-Module (Join-Path $PSScriptRoot 'SetupTransport.psm1') -PassThru
    & $transport { param($value) Assert-SantaSetupBinding $value } $binding
    $origin = ([uri]$binding.Origin).GetLeftPart([UriPartial]::Authority)
    if ($SyncUrl -cne ($origin + '/public/santa/sync/') -or ($TenantId -and $binding.TenantId -ine $TenantId)) {
        throw 'The private deployment binding differs from the profile origin or selected tenant.'
    }
    Get-SantaPilotRevision $binding
}

Export-ModuleMember -Function Get-SantaPilotRevision, Get-SantaPilotProfileRevision
