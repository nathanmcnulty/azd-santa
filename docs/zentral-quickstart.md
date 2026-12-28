# Connect one Monitor Mac to Zentral

Use this optional lab to see one Mac check in, then return it to standalone
Monitor mode. If you only want Santa installed, [stop at the Intune pilot](deployment.md#intune-only-monitor-pilot).
The lab uses a billable VM in West US 2 and temporary HTTPS access. It needs
an operator present. It cannot provide continuous sync.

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

## 1. Get the sign-in address before creating anything

```powershell
$server = './experiments/vm/Invoke-SantaZentralServer.ps1'
$pilot = './scripts/Invoke-SantaZentralPilot.ps1'
$lab = @{ EnvironmentName = 'school-lab01' }
$subscription = Read-Host 'Azure subscription ID'
$plan = & $server @lab -SubscriptionId $subscription
$plan
```

Register the **CallbackUri** exactly as printed for a single-tenant Web app.
Require assignment and give **Santa.Operator** to one user. Sign in as that
user, even if a different administrator grants consent. Save the
[four private settings](operator-mfa.md#entra-operator-onboarding) in
`~/.config/azd-santa/school-lab01.entra` using your lab name and mode 0600.
This disposable path assumes Entra-only access. If access is lost, retire
the lab. [Local recovery](../experiments/vm/README.md#optional-entra-sign-in-on-a-fresh-vm)
requires setup before first sign-in.

## 2. Install and sign in

```powershell
& $server @lab -Action Install -SubscriptionId $subscription
& $server @lab -Action Certificate
$source = Read-Host 'Approved public IPv4 followed by /32'
& $server @lab -Action Open -SourceCidr $source
```

Run each step only after the previous one succeeds. Install runs the nested
VM template. Certificate temporarily opens port 443 for certificate validation
with the app held offline. Open permits the app only from the selected address.
Everyone behind that NAT can reach the sign-in page.

Wait for the opening notice. Keep the command running and visit
`/accounts/login/` on the printed origin from the Mac’s network. Once Zentral
opens, let the command finish closing access. Each window lasts at most five
minutes. Reopen as needed after confirmed closure. If interrupted, follow
[network recovery](https-edge.md#restricted-one-mac-application-window) before retrying.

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
    OperatorObjectId = Read-Host 'Assigned Entra user object ID'
}
& $server @lab @device -Action Enroll -Serial (Read-Host 'Serial') -HardwareUuid (Read-Host 'Hardware UUID')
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
& $pilot @mac -Action Prepare -ExpectedSyncOrigin $plan.Origin

Connect-MgGraph -TenantId $mac.TenantId -ContextScope Process -Scopes DeviceManagementConfiguration.ReadWrite.All,Group.Read.All,Device.Read.All
Set-MgRequestContext -MaxRetry 0 -ClientTimeout 30
$preview = & $pilot @mac -Action Inspect
$preview.target
& $pilot @mac -Action Apply -ExpectedSyncOrigin $plan.Origin -ExpectedCurrentProfileSha256 $preview.currentProfileSha256
```

Apply updates the existing configuration only. If the Mac still shows sync
disabled, check its status in Company Portal. When `santactl status` shows
the expected server, run `& $server @lab -Action Open -SourceCidr $source`
again. During the window run `santactl sync` on the Mac. After closure, run
`& $server @lab @device -Action Status`. Look for **Completed** and a fresh
postflight matching the Mac’s successful sync time. Confirm Monitor mode and
the active extension on the Mac. No rule publication is needed for this check.

## 5. Return to standalone Monitor mode

If you separately tested a rule, remove it on the server and sync the Mac
before disconnecting. Verify the Mac is back to its original rules.

```powershell
& $pilot @mac -Action Restore
```

Wait for `santactl status` to show Monitor and sync disabled. Verify the
extension and original rules. [Retire the VM and its resources](../experiments/vm/README.md#cost-and-stop-controls),
revoke the temporary credential, remove the disposable enterprise app and
registration, and securely remove the private export and settings.

**If a command stops**, preserve the directory. Use `& $pilot @mac -Action Observe`
after an uncertain Apply or Restore. It checks Intune only. Never repeat an
uncertain write. For enrollment, [inspect the saved attempt](pilot-enrollment-transport.md).
