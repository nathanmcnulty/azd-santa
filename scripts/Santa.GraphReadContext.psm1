#Requires -Version 7.6
Set-StrictMode -Version Latest

function Test-SantaGraphContextLabel($Value, [string] $Expected) {
    return ($Value -is [string] -or $Value -is [Enum]) -and
        [string]::Equals([string]$Value, $Expected, [StringComparison]::Ordinal)
}

function Assert-SantaGraphReadContext {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowNull()][object] $Context,
        [Parameter(Mandatory)][string] $TenantId,
        [Parameter(Mandatory)][string] $ExpectedAccount,
        [Parameter(Mandatory)][string[]] $Scopes,
        [string] $Environment
    )

    if ($null -eq $Context) {
        throw 'SantaGraph.NoSession: Run this command in the PowerShell session that already has the approved Microsoft Graph browser or broker context. Santa cannot open a new session because the SDK can fall back to device-code authentication.'
    }
    foreach ($property in @('TenantId', 'Account', 'AuthType', 'Environment', 'TokenCredentialType', 'Scopes')) {
        if (-not $Context.PSObject.Properties[$property]) {
            throw 'SantaGraph.IncompatibleSession: The session does not report the delegated Graph context required for this read.'
        }
    }
    if ($Context.TenantId -isnot [string] -or -not [string]::Equals($Context.TenantId, $TenantId, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'SantaGraph.WrongTenant: Use the session for the selected tenant.'
    }
    if ($Context.Account -isnot [string] -or -not [string]::Equals($Context.Account, $ExpectedAccount, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'SantaGraph.WrongAccount: Use the session for the selected account.'
    }
    if (-not (Test-SantaGraphContextLabel $Context.AuthType 'Delegated') -or
        -not (Test-SantaGraphContextLabel $Context.TokenCredentialType 'InteractiveBrowser') -or
        $Context.Environment -isnot [string] -or [string]::IsNullOrWhiteSpace($Context.Environment) -or
        ($Environment -and -not [string]::Equals($Context.Environment, $Environment, [StringComparison]::Ordinal))) {
        throw 'SantaGraph.IncompatibleSession: Use a delegated browser or broker Graph session for the selected cloud.'
    }
    if ($Context.Scopes -isnot [System.Collections.IEnumerable] -or $Context.Scopes -is [string]) {
        throw 'SantaGraph.IncompatibleSession: The session does not report a collection of delegated scopes.'
    }
    $observedScopes = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($observedScope in $Context.Scopes) {
        if ($observedScope -isnot [string] -or [string]::IsNullOrWhiteSpace($observedScope)) {
            throw 'SantaGraph.IncompatibleSession: The session reports an invalid delegated scope.'
        }
        [void]$observedScopes.Add($observedScope)
    }
    foreach ($scope in $Scopes) {
        if (-not $observedScopes.Contains($scope)) {
            throw "SantaGraph.MissingScope: The session lacks the required delegated scope '$scope'."
        }
    }
}

function Get-SantaGraphSession {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][guid] $TenantId,
        [Parameter(Mandatory)][ValidatePattern('^[^@\s]+@[^@\s]+$')][string] $ExpectedAccount,
        [Parameter(Mandatory)][string[]] $Scopes,
        [Parameter(Mandatory)][ValidateSet('Process', 'CurrentUser')][string] $ContextScope,
        [switch] $AllowGraphReauthentication,
        [guid] $GraphClientId = '14d82eec-204b-4c2f-b7e8-296a70dab67e',
        [string] $Environment = 'Global'
    )

    if ($TenantId -eq [guid]::Empty -or $GraphClientId -eq [guid]::Empty) {
        throw 'SantaGraph.InvalidTarget: Select the approved tenant and Graph application.'
    }
    try { $context = Get-MgContext -ErrorAction Stop -Verbose:$false -Debug:$false }
    catch { throw 'SantaGraph.ContextUnavailable: Inspect the installed Microsoft.Graph.Authentication module in the approved PowerShell session.' }

    Assert-SantaGraphReadContext -Context $context -TenantId $TenantId -ExpectedAccount $ExpectedAccount -Scopes $Scopes -Environment $Environment
    $clientProperty = $context.PSObject.Properties['ClientId']
    $observedClientId = [guid]::Empty
    if (-not $clientProperty -or $clientProperty.Value -isnot [string] -or
        -not [guid]::TryParse($clientProperty.Value, [ref]$observedClientId) -or
        $observedClientId -ne $GraphClientId) {
        throw 'SantaGraph.WrongClient: Use the context for the approved Microsoft Graph application.'
    }
    $scopeProperty = $context.PSObject.Properties['ContextScope']
    if (-not $scopeProperty -or -not (Test-SantaGraphContextLabel $scopeProperty.Value $ContextScope)) {
        throw "SantaGraph.WrongContextScope: Use an approved Graph context with the '$ContextScope' session lifetime."
    }
    if (-not $AllowGraphReauthentication) {
        throw 'SantaGraph.SilentReuseUnavailable: Graph PowerShell can prompt while authorizing a request. Run the standalone command with -AllowGraphReauthentication only when browser or broker interaction is approved for this operation.'
    }
    return $context
}

Export-ModuleMember -Function Assert-SantaGraphReadContext, Get-SantaGraphSession
