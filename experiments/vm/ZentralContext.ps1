#Requires -Version 7.6
# Shared local lookup. Return only the fields used by the guided commands.
function Get-SantaZentralContext {
    param($vm,[string]$EnvironmentName,[switch]$Federated)
    $flags = 'SANTA_PRIVATE_BACKEND_INSTALL','SANTA_PRIVATE_HTTPS_ORIGIN','SANTA_PRIVATE_ENTRA'
    if ($Federated) { $flags += 'SANTA_OPERATOR_FEDERATION' }
    $path,$binding,$saved = & $vm {
        param($name,$settings)
        $values = Invoke-PrivateAzd @('env','get-values','--environment',$name,'--output','json','--no-prompt') -Json -SingleDocument
        foreach ($flag in $settings) {
            if ($values[$flag] -isnot [string] -or $values[$flag] -cne 'true') { throw 'Select an installed Entra HTTPS lab.' }
        }
        $file = $values['SANTA_OPERATOR_BINDING_PATH']
        if ($values['AZURE_ENV_NAME'] -cne $name -or $file -isnot [string] -or
            [IO.Path]::GetDirectoryName($file) -cne (Get-PrivateEnvironmentDirectory $name) -or
            [IO.Path]::GetFileName($file) -cnotmatch '\Aoperator-binding-[a-f0-9]{32}\.json\z') { throw 'Wrong environment or binding path.' }
        try {
            Assert-SantaPrivateDestination (Join-Path (Get-PrivateEnvironmentDirectory $name) ("path-check-" + [guid]::NewGuid()))
            $bound = ConvertFrom-PrivateVmStatusJson (Read-PrivateVmStatusFile $file 4096)
            Assert-SantaSetupBinding $bound
            Assert-PrivateProvisionedVmOutputs $values $bound
            if ($bound.EnvironmentName -cne $name) { throw 'Environment mismatch.' }
        } catch { throw 'Invalid or mismatched operator binding.' }
        $file,$bound,$values
    } $EnvironmentName $flags

    [pscustomobject]@{
        Binding=$binding
        BindingPath=$path
        KeepRunning=$saved['SANTA_KEEP_RUNNING'] -ceq 'true'
        SourceCidr=$saved['SANTA_PORTAL_SOURCE']
        BackupEnabled=$saved['SANTA_POLICY_BACKUP'] -ceq 'true'
        PolicyFile=$saved['SANTA_POLICY_FILE']
        Selection=$saved['SANTA_POLICY_SELECTION']
    }
}

function Get-SantaZentralOperator {
    param($vm,$binding)
    & $vm {
        param($target)
        $file = Join-Path $HOME ".config/azd-santa/$($target.EnvironmentName).entra.json.complete"
        $user = ConvertFrom-PrivateVmStatusJson (Read-PrivateVmStatusFile $file 8192)
        $account = Invoke-PrivateAzure @('account','show','--subscription',$target.SubscriptionId) -SingleDocument
        if ($account.id -ne $target.SubscriptionId -or $account.tenantId -ne $target.TenantId -or
            $account.user.type -ne 'user' -or $account.state -ne 'Enabled' -or $account.environmentName -ne 'AzureCloud' -or
            $user.subscription -ne $target.SubscriptionId -or $user.tenant -ne $target.TenantId -or
            $user.callback -cne "$($target.Origin)/accounts/entra/callback/" -or [guid]$user.operator -eq [guid]::Empty) {
            throw 'Verify the setup account and saved Entra registration.'
        }
        @{Account=$account.user.name; OperatorObjectId=[guid]$user.operator}
    } $binding
}

function Get-SantaEnrollmentDirectory([string]$PrivateDirectory) {
    if ($IsWindows -or ![IO.Path]::IsPathFullyQualified($PrivateDirectory) -or
        [IO.Path]::TrimEndingDirectorySeparator($PrivateDirectory) -cne [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($PrivateDirectory))) {
        throw 'Supply a canonical absolute POSIX -PrivateDirectory.'
    }
    $directory = Get-Item -LiteralPath $PrivateDirectory -Force
    if ($directory -isnot [IO.DirectoryInfo] -or [int]$directory.UnixFileMode -ne 448 -or
        $directory.UnixStat.UserId -ne [int](& id -u)) { throw 'Use an existing owner-only directory (0700).' }
    for ($parent = $directory; $parent; $parent = $parent.Parent) {
        if (($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $parent.Name -eq '.git' -or
            (Test-Path -LiteralPath (Join-Path $parent.FullName '.git'))) { throw 'Choose a non-link directory outside Git.' }
    }
    $directory
}
