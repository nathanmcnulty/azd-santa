#Requires -Version 7.6
Describe 'Current permission evidence inventory' {
    BeforeAll {
        $root = Split-Path $PSScriptRoot -Parent
        $manifest = Get-Content (Join-Path $root 'azd-permissions.json') -Raw | ConvertFrom-Json
    }

    It 'binds every evidence record to current repository file bytes' {
        $evidence = @($manifest.requirements.evidence)
        $evidence.Count | Should -BeGreaterThan 0
        foreach ($entry in $evidence) {
            $path = Join-Path $root $entry.path
            Test-Path -LiteralPath $path -PathType Leaf | Should -BeTrue -Because $entry.path
            (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() |
                Should -BeExactly $entry.sha256 -Because "the hash describes current source '$($entry.path)', not documentationUrl content"
        }
    }

    It 'preserves partial coverage and distinguishes historical provenance from current hashes' {
        $manifest.coverage | Should -BeExactly 'partial'
        $manifest.gaps.Count | Should -BeGreaterThan 0
        ($manifest.gaps -join "`n") | Should -Match 'sha256 fields bind current repository file bytes'
        ($manifest.gaps -join "`n") | Should -Match 'historical documentationUrl'
        foreach ($entry in @($manifest.requirements.evidence | Where-Object documentationUrl)) {
            $entry.documentationUrl | Should -Match '^https://github\.com/nathanmcnulty/azd-santa/blob/[a-f0-9]{40}/'
        }
    }

    It 'inventories only the root ARM deployment and tagged resource group as default-enabled' {
        $rootProvision = @($manifest.requirements | Where-Object { $_.feature -ceq 'root-azd-provision' })
        $rootProvision.Count | Should -BeExactly 1
        $rootProvision[0].defaultEnabled | Should -BeTrue
        foreach ($entry in ($manifest.requirements | Where-Object { $_.feature -cne 'root-azd-provision' })) {
            $entry.defaultEnabled | Should -BeFalse -Because $entry.feature
        }

        $rootProvision[0].resource | Should -BeExactly 'Azure Resource Manager'
        $rootProvision[0].kind | Should -BeExactly 'azure-rbac'
        $rootProvision[0].phase | Should -BeExactly 'deployment'
        $rootProvision[0].evidence.path | Should -Contain 'infra/main.bicep'
        $actions = @(
            'Microsoft.Resources/deployments/read'
            'Microsoft.Resources/deployments/write'
            'Microsoft.Resources/subscriptions/resourceGroups/read'
            'Microsoft.Resources/subscriptions/resourceGroups/write'
        )
        $rootProvision[0].permission | Should -BeExactly ($actions -join '; ') -Because 'the root template requires no compute, Graph, or role assignment permissions'
    }

    It 'inventories only selected management reads for the optional private VM status command' {
        $requirement = @($manifest.requirements | Where-Object { $_.feature -ceq 'optional-private-vm-status' })
        $requirement.Count | Should -Be 1
        $requirement[0].defaultEnabled | Should -BeFalse
        $requirement[0].kind | Should -BeExactly 'azure-rbac'
        $requirement[0].evidenceState | Should -BeExactly 'code'
        $actions = @(
            'Microsoft.Resources/subscriptions/read'
            'Microsoft.Resources/subscriptions/resourceGroups/read'
            'Microsoft.Compute/virtualMachines/read'
            'Microsoft.Resources/deployments/read'
            'Microsoft.Compute/virtualMachines/instanceView/read'
        )
        $requirement[0].permission | Should -BeExactly ($actions -join '; ')
        $paths = @(
            'zentral/Status.ps1'
            'experiments/vm/Get-SantaPrivateVmStatus.ps1'
            'experiments/vm/PrivateVmInstall.psm1'
            'experiments/server/SetupTransport.psm1'
        )
        ($requirement[0].evidence.path -join '|') | Should -BeExactly ($paths -join '|')
    }

    It 'documents the backup-store history export permission without granting it' {
        $requirement = @($manifest.requirements | Where-Object { $_.feature -ceq 'independent-backup-store-creation' })
        $requirement.Count | Should -BeExactly 1
        ($requirement[0].permission -split '; ') | Should -Contain 'Microsoft.Resources/deployments/exportTemplate/action'
        $requirement[0].defaultEnabled | Should -BeFalse
        $requirement[0].rationale | Should -Match 'Observe never submits; on Succeeded it reads the exact selected subscription deployment through az deployment sub export'
    }
    It 'inventories the exact current declared Graph scope set for <feature>' -ForEach @(
        @{ feature = 'intune-package-publication'; path = 'scripts/Invoke-SantaIntunePackage.ps1' }
        @{ feature = 'intune-profile-publication'; path = 'scripts/Invoke-SantaIntuneProfiles.ps1' }
        @{ feature = 'intune-profile-status'; path = 'scripts/Get-SantaIntuneProfileStatus.ps1' }
    ) {
        # Parse declarations without loading the script or invoking authentication.
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root $path), [ref]$tokens, [ref]$errors)
        $errors | Should -BeNullOrEmpty
        $connect = @($ast.FindAll({ param($node)
            $node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Connect-MgGraph'
        }, $true))
        $connect.Count | Should -Be $(if ($feature -eq 'intune-package-publication') { 2 } else { 1 })
        $scopeSets = foreach ($command in $connect) {
            $elements = $command.CommandElements
            $scopeParameters = @($elements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -eq 'Scopes' })
            $scopeParameters.Count | Should -Be 1
            $index = $elements.IndexOf($scopeParameters[0])
            $value = $elements[$index + 1]
            if ($value -is [System.Management.Automation.Language.VariableExpressionAst]) {
                $scopeName = $value.VariablePath.UserPath
                $assignment = @($ast.FindAll({ param($node)
                    $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                    $node.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and
                    $node.Left.VariablePath.UserPath -eq $scopeName
                }, $true))
                $assignment.Count | Should -Be 1
                $value = $assignment[0].Right.Expression
            }
            $value.SafeGetValue()
        }
        $requested = @($scopeSets | Sort-Object -Unique)
        $requested.Count | Should -BeGreaterThan 0
        $inventoried = @($manifest.requirements | Where-Object { $_.feature -eq $feature -and $_.resource -eq 'Microsoft Graph' -and $_.kind -eq 'delegated' })
        (($inventoried.permission | Sort-Object -Unique) -join '|') | Should -BeExactly ($requested -join '|')
        foreach ($entry in $inventoried) { $entry.evidence.path | Should -Contain $path }
    }
}
