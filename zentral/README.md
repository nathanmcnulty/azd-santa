# Guided Zentral setup

Use this optional pilot from a full checkout on Linux or macOS. You need
PowerShell 7.6+, Microsoft.Graph.Authentication, Python 3 with cryptography,
Azure CLI and azd 1.40+. Sign in to Azure CLI and azd. Use an Azure CLI
account authorized for [setup and personal consent](../docs/zentral-quickstart.md#2-set-up-the-server-and-sign-in).
It needs to be able to [look up the administrator](https://learn.microsoft.com/en-us/graph/api/user-get?view=graph-rest-1.0)
in the subscription’s directory. The guide requests no tenant-wide consent.

Start from the repository root.

```sh
cd zentral
azd up
```

1. Choose a fresh name (2–32 lowercase letters, digits or hyphens, starting
   with a letter or digit), the approved subscription and **West US 2**.
2. Accept your sign-in name or enter the dashboard administrator’s Entra
   user principal name. This person gets full control and handles enrollment.
   The Administrators group starts empty. [Add Read Only now or later](../docs/zentral-quickstart.md#give-teammates-access).
3. Choose **Fresh** for the lowest cost. For **Fresh with hourly backup**,
   supply a new recovery file path. For **Restore latest**, supply your
   existing recovery file. You must use the original enrollment operator,
   Zentral revision and Mac. If the old environment is available, use
   [Recover](manage.md) to check the operator and revision first. Restore only after [retiring the old VM](../docs/portable-policy.md).
   Use an absolute path in a private folder outside Git. Keep the key safe.
   Storage is billed separately and survives VM retirement. Setup checks
   the store before creating an app or VM and again before changing access.
4. Choose continuous billing or accept scheduled shutdown roughly two hours
   after provisioning. Supply the stable public IPv4 of your trusted network.
   Everyone sharing that address can reach the sign-in page.
5. Review the plan. Press Enter to cancel or type **yes** to proceed.
   Complete Graph sign-in as the setup account, then open the printed
   dashboard link as the chosen administrator.

**Recovery finishes during enrollment.** A working dashboard confirms access
only. Neither opening it nor running this guide connects a Mac to Zentral.

## Manage the server

Run `pwsh -File ./Manage.ps1 school` from this folder with your environment
name. Add `Check`, `Stop`, `Resume`, `Maintain`, `Backup` or `Recover` for
[everyday administration](manage.md). Advanced manual commands follow.

## Continue or stop

In PowerShell from the repository root, reuse your setup values. The ID
lookup below reads the existing registration. Keep the same Azure CLI account.

```powershell
$server = './experiments/vm/Invoke-SantaZentralServer.ps1'
$pilot = './scripts/Invoke-SantaZentralPilot.ps1'
$name = Read-Host 'Environment name'
$lab = @{ EnvironmentName = $name }
$registration = Get-Content "$HOME/.config/azd-santa/$name.entra.json.complete" -Raw | ConvertFrom-Json
$operator = $registration.operator
$identity = @{
    SubscriptionId = $registration.subscription
    TenantId = $registration.tenant
    OperatorObjectId = $operator
    ExpectedAccount = az account show --subscription $registration.subscription --query user.name -o tsv
}
$plan = & $server @lab -SubscriptionId $identity.SubscriptionId
$source = Read-Host 'Original public IPv4 followed by /32'
```

With approval, continue at [Enroll the Mac](../docs/zentral-quickstart.md#3-enroll-the-mac).
To finish without enrolling, run `& $server @lab -Action StopPortal -SourceCidr $source`
and follow [shutdown and removal](../docs/zentral-quickstart.md#retire-the-server).
Use the VM commands for cleanup. Avoid `azd down` here. It skips the VM retirement checks
and the Entra cleanup. If setup stops, [inspect the existing attempt](../docs/zentral-quickstart.md#if-a-step-stops)
before retrying. Do not run Up again to resume an existing deployment.

## Design and acceptance

An administrator should be able to run `azd up` here and reach the Santa
dashboard without copying GUIDs or assembling PowerShell switches. This
directory owns the questions. The existing VM project owns every deployment
and its lifecycle. Keep the root Intune project independent.

- Use the selected Azure subscription, West US 2 and an existing Entra user.
  Offer a fresh server, a fresh server with encrypted policy backup, or a
  replacement using a recovery file. Keep Administrators empty and offer
  Read Only now or later.
- Before writes, show the target, cost, identity, policy choice and single
  source IP. Require explicit confirmation. Stop on incomplete input,
  an existing deployment or a failed step. Never repeat a write automatically.
- Reuse managed sign-in, the certificate workflow and the restricted portal.
  Print the dashboard link only after startup. Keep keys out of this project.
- Leave Mac enrollment, policy application and Intune changes separate.
  Verify the guide with local stand-ins and a real azd invocation that
  cannot provision resources.
