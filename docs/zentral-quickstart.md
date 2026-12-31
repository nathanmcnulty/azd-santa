# Connect one Monitor Mac to Zentral

Use this optional lab to see one Mac check in, then return it to standalone
Monitor mode. If you only want Santa installed, [stop at the Intune pilot](deployment.md#intune-only-monitor-pilot).
The lab uses a billable VM in West US 2. [Guided setup](../zentral/README.md)
starts a [bookmarkable dashboard](zentral-portal.md) and offers continuous
operation. For the manual PowerShell setup below, add `-ManagedSignIn -KeepRunning`
to the Up command for continuous operation and choose the portal option.
The VM stays billable until you stop it.

Start in the full checkout used for your [Intune deployment](deployment.md).
Keep its original profile and status files in place. If you used the standalone
ZIP, bring its two `.azure/azd-santa/intune-{profiles-receipt,profile-status}.json`
files into the same directory in the matching full checkout. Confirm Santa is
healthy, unsynced and in Monitor mode on the one approved Mac.

Use one dedicated PowerShell 7.6+ session on Linux or macOS, Azure CLI and azd signed into the approved
subscription, Python 3 with `cryptography`, and Microsoft.Graph.Authentication.
Get approval for the lab, Entra app, network access and profile change. Keep
credentials off the command line and disable transcripts. Replace the examples
below with your own values.

For guided installation, run `azd up` in the `zentral` folder.
The guide handles steps 1 and 2 and starts the dashboard. Use the commands
below for manual setup, a different Graph setup account, or a specific snapshot.

## 1. Choose the enrollment operator and preview the lab

Use a fresh lab name. Enter the **user object ID** of the person signing in to
Zentral. Granting consent as a different administrator does not give that
administrator the operator role.

```powershell
$server = './experiments/vm/Invoke-SantaZentralServer.ps1'
$pilot = './scripts/Invoke-SantaZentralPilot.ps1'
$lab = @{ EnvironmentName = 'school-lab01' }
$subscription = Read-Host 'Azure subscription ID'
$operator = Read-Host 'Entra operator user object ID'
$plan = & $server @lab -SubscriptionId $subscription
$plan
```

## 2. Set up the server and sign in

Choose **one** setup path. Both run the nested `azd up` and offer to obtain
a trusted certificate. Certificate validation temporarily exposes port 443
with the application held offline. Confirm the printed address.

For optional [hourly policy backup or recovery](portable-policy.md), choose
`-BackupKeyFile` or `-RestoreFrom` on the `Up` line below. Both use a separate
storage group that survives VM retirement.

**Automatic registration** uses Graph PowerShell during guided setup.
Run in a fresh PowerShell window as an authorized administrator.
`-SetupSignIn` requests `Application.ReadWrite.All`, `AppRoleAssignment.ReadWrite.All`,
`DelegatedPermissionGrant.ReadWrite.All` and `Group.ReadWrite.All` for guided setup and removal. The command
closes its own Graph session. If you already have a setup session with these
permissions, zero retries and a 30-second timeout, omit `-SetupSignIn`.

The new app gets [single-user consent](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/grant-consent-single-user)
for `openid profile`. The administrator may still need to authorize Graph
PowerShell. Bare `azd up` in `experiments/vm` skips registration. If Zentral asks for consent,
leave organization-wide consent unchecked and check the app and account.

```powershell
$identity = @{
    SubscriptionId = $subscription
    OperatorObjectId = $operator
    TenantId = Read-Host 'Entra tenant ID for the Azure subscription'
    ExpectedAccount = Read-Host 'Setup administrator UPN'
}
& $server @lab @identity -Action Up -RegisterOperator -SetupSignIn
```

This creates a new single-tenant Web app with the exact callback, requires
assignment, assigns `Santa.Operator`, verifies consent and saves a one-day
credential privately under `~/.config/azd-santa/`. Keep the files for removal.
The directory must be owner-only (0700). If setup stops, see recovery below.

### Give teammates access

Guided registration always creates **Administrators**. Add `-ReadOnlyGroup`
to the `Up` command above to create **Read Only** at the same time.
Both groups start empty. In Entra, add trusted users directly to the group
named `Santa Zentral <environment> <role>`.
[Group assignment requires Entra ID P1 or P2 and direct membership](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/assign-user-or-group-access-portal).

| Group | Access |
| --- | --- |
| Administrators | Full Zentral administration |
| Read Only | View Santa configurations, rules, targets and target events |

**To add Read Only later**, run this from the same workstation using the
original setup values. You can rerun it to verify an existing group.
No VM redeployment is needed. If a member has already signed in, Entra
may show a default assignment for that user. Adding Read Only and removing
the app both accept it when the same user has personal consent for just
`openid profile` on this app. Leave that assignment in place.

```powershell
& $server @lab @identity -Action AddReadOnlyGroup -SetupSignIn
```

This works for registrations created with the two-role version. Older apps
with only `Santa.Operator` need a new guided deployment. The old
`-AdminGroup` switch is still accepted and is no longer needed.

If someone belongs to both groups, administrator access wins. Only the named
operator gets automatic consent and can authorize the pilot enrollment command.
Other users may see a consent prompt. Existing [sessions](operator-mfa.md#entra-operator-onboarding)
can continue for up to an hour after membership changes.

### Longer pilots

Add `-ManagedSignIn` to the automatic registration
command. Azure manages the server credential. The assigned person still
signs in through Entra. This option creates one user-assigned managed
identity on the fresh VM and ties it to the new application. It gives that
identity no Azure roles. Use this only on a dedicated VM where every process
with access to Azure instance metadata can be trusted with the app identity.
The installer must be able to create and attach that identity. Sign-in
requires access from the web container to Azure instance metadata.
The [one-Mac trial](backend-status.md#one-mac-recovery-trial-december-28-2026)
verified the browser callback with two successive VM identities.

Add `-KeepRunning` separately to skip automatic VM shutdown. For a fresh
server that also backs up policy, replace the Up line above with this one.

```powershell
& $server @lab @identity -Action Up -RegisterOperator -SetupSignIn -ManagedSignIn -KeepRunning -BackupKeyFile "$HOME/private/santa-recovery.json"
```

On a fresh replacement use `-RestoreFrom` with the same file in place of
`-BackupKeyFile`. Follow [policy recovery](portable-policy.md) before
connecting the Mac. See [device HTTPS and maintenance](https-edge.md#schedule-maintenance)
for renewal and failure alerts.

**Manual alternative** for teams without those setup permissions. Register
the printed `CallbackUri`, require assignment, give the user `Santa.Operator`
and save the [four settings](operator-mfa.md#entra-operator-onboarding)
in `~/.config/azd-santa/school-lab01.entra` with your lab name and mode 0600.
Run `& $server @lab -Action Up -SubscriptionId $subscription` instead.

**Sign in** as the assigned operator. This VM uses direct Entra OIDC.
Preconsent leaves interactive authentication and MFA in place. If Entra-only
access is lost, retire the lab. [Local recovery](../experiments/vm/README.md#optional-entra-sign-in-on-a-fresh-vm)
requires setup before first sign-in.

Choose one address for HTTPS. Everyone behind that NAT can reach the sign-in
page. Use a trusted network with a stable public IPv4 address.

```powershell
$source = Read-Host 'Approved public IPv4 followed by /32'
```

**Everyday dashboard.** With approval for persistent access, start the portal,
bookmark the printed link and sign in. You can close the terminal. Keep the
portal running through enrollment in step 3. During a restart, leave the
sign-in page open. It retries every 15 seconds while the server starts.

```powershell
& $server @lab -Action StartPortal -SourceCidr $source
```

**Short trial.** Alternatively run `& $server @lab -Action Open -SourceCidr $source`.
Wait for the opening notice, visit `/accounts/login/` on the printed origin
and leave the command running until it closes access (at most five minutes).
If interrupted, follow [network recovery](https-edge.md#restricted-one-mac-application-window)
before retrying.

## 3. Enroll the Mac

On the Mac, find the serial and hardware UUID with
`system_profiler SPHardwareDataType`. Use a fresh private folder outside Git.
The Azure CLI account can differ from the Entra operator and Intune publisher.

```powershell
$folder = Join-Path $HOME $lab.EnvironmentName
New-Item -ItemType Directory -Path $folder -ErrorAction Stop | Out-Null
chmod 700 $folder
$device = @{
    PrivateDirectory = $folder
    Account = Read-Host 'Azure CLI account UPN'
    OperatorObjectId = $operator
}
& $server @lab @device -Action Enroll -Serial (Read-Host 'Serial') -HardwareUuid (Read-Host 'Hardware UUID')
```

**If you started the portal**, switch to the combined service now. The
bookmark stays the same. The original operator must have signed in recently.
Keep `$access` for checks, [scheduled maintenance](https-edge.md#schedule-maintenance)
and shutdown.

```powershell
$access = @{SourceCidr=$source; Portal=$true}
& $server @lab -Action StopPortal -SourceCidr $source
& $server @lab @device @access -Action StartSync
& $server @lab @device @access -Action CheckSync
```

Keep the export private. Save the [source review notes](intune-sync-profile-publisher.md#prepare-the-zentral-qualification-offline)
for this release as `review.txt` in that folder. The next command binds the notes
and export together. It cannot perform the review for you.

## 4. Review and connect

Continue in the same window. Set the request context immediately after Graph sign-in, before any Graph requests. For an azd Intune deployment set
`$mac.EnvironmentName` to the **Intune** environment name. Omit that line for
the standalone files. Check the tenant, Mac, group and origin before confirming.

```powershell
$mac = @{
    TenantId = Read-Host 'Intune tenant ID'
    ExpectedAccount = Read-Host 'Intune publisher UPN'
    ExpectedDeviceName = Read-Host 'Intune device name'
    PrivateDirectory = $folder
}
# $mac.EnvironmentName = 'my-intune-environment'

Connect-MgGraph -TenantId $mac.TenantId -ContextScope Process -Scopes DeviceManagementConfiguration.ReadWrite.All,Group.Read.All,Device.Read.All
Set-MgRequestContext -MaxRetry 0 -ClientTimeout 30
& $pilot @mac -Action Connect -ExpectedSyncOrigin $plan.Origin
```

Connect inspects the existing configuration, prepares or reuses the reviewed
profile and applies it only to an unsynced baseline. Use `-WhatIf` for a
read-only target preview. If the Mac still shows sync
disabled, check its status in Company Portal. Once the expected server appears,
run `santactl sync` on the Mac. For the short trial, reopen the window first
and wait for it to close after the sync. Then run
`& $server @lab @device -Action Status`. Look for **Completed** and a fresh
postflight matching the Mac’s successful sync time. Confirm Monitor mode and
the active extension on the Mac. No rule publication is needed for this check.

### Daily checks

With guided setup, use `./zentral/Manage.ps1 school Check` with your
[environment name](../zentral/manage.md). For manual checks, use your setup variables.

Run `./zentral/Status.ps1 @lab @device @access` after starting sync.
Use just `@lab` to check power and estimated cost without contacting the guest.
See [server status and recovery](../zentral/status.md) for the dashboard-only check.

### Pause and resume

**Everyday access.** A persistent listener restarts when the VM boots.
Use `& $server @lab -Action Stop` to deallocate the VM and
`& $server @lab -Action Resume -KeepRunning` to restart a continuous deployment.
If you disabled the listener with StopPortal or StopSync before the pause,
restart it separately. Use StartPortal to sign in again if needed, then
StopPortal and `& $server @lab @device @access -Action StartSync` for combined access.
With sync running, [use MaintainSync](https-edge.md#renew-during-persistent-sync)
to check the certificate and renew when due.

**Short trial.** Finish the HTTPS window and run
`& $server @lab -Action Stop`. Keep the nested environment and the private
folder. Later run `& $server @lab -Action Resume` to start the same deallocated
VM and reset its shutdown schedule to two hours ahead. Check for `running`.
Resume does not open access, repeat enrollment or extend the one-day Entra
credential. Use Open again to sign in and verify the service.

Use [standalone certificate maintenance](https-edge.md#certificate-maintenance)
only when all listeners are stopped.

## 5. Return to standalone Monitor mode

If you separately tested a rule, remove it on the server and sync the Mac
before disconnecting. Verify the Mac is back to its original rules.

```powershell
& $pilot @mac -Action Restore
```

Wait for `santactl status` to show Monitor and sync disabled. Verify the
extension and original rules. Confirm nothing else depends on the server.
For the combined service, remove any maintenance schedule and run
`& $server @lab @device @access -Action StopSync` before deallocating.

### Retire the server

Stop deallocates the VM. Check for `PowerState = deallocated` before Retire,
which [deletes the lab group, disk and public IP](../experiments/vm/README.md#cost-and-stop-controls).

```powershell
& $server @lab -Action Stop
& $server @lab -Action Retire
```

For automatic registration, sign out of any active Intune Graph session
first. Empty both Entra groups if present. Use the same setup administrator.
Removal checks the saved IDs,
callback, operator, grant and credential before revoking access, deleting
the recorded empty groups, both app objects and the generated files.

```powershell
& $server @lab @identity -Action RemoveOperator -SetupSignIn
```

For manual registration revoke the temporary credential and remove the
disposable enterprise app and registration yourself. Verify removal and
securely remove the private export and any remaining private settings.

## If a step stops

Never repeat an uncertain write. Preserve the private files. For interrupted
registration or group creation, use `role` and `readerRole` in `<lab>.entra.json` to identify the exact
`azd-santa-<role ID>` app tag or group description in Entra. If setup or deletion was partial, inspect
and retire only the matching lab objects manually. Check the
[VM status](../experiments/vm/README.md#cost-and-stop-controls) before
proceeding. If the external check times out, setup closes access and checks
for a certificate saved on the VM. If setup reports **No issued certificate**,
run `& $server @lab -Action Certificate` to retry on the same VM. Keep the
existing files. For uncertain network changes use the
[network recovery steps](https-edge.md#restricted-one-mac-application-window).
For enrollment [inspect the saved attempt](pilot-enrollment-transport.md).
After an uncertain Connect or Restore, run `& $pilot @mac -Action Observe`.
This checks Intune only.
