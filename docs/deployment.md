# Santa deployment

## Verify and extract the pilot kit

Get the pilot ZIP from your maintainer. Use the exact filename and SHA-256
they share separately through a trusted channel. In PowerShell, from the
folder containing the ZIP, replace both placeholders and run:

```powershell
$zipName = '<exact ZIP filename from your maintainer>'
$expected = '<SHA-256 from your maintainer>'
$actual = (Get-FileHash -LiteralPath (Join-Path . $zipName) -Algorithm SHA256 -ErrorAction Stop).Hash
if ($actual -ne $expected) { throw 'Pilot ZIP checksum mismatch.' }
```

Extract that ZIP only after the hashes match, then open `START-HERE.md`
in the extracted folder.

## Intune-only Monitor pilot

Keep Santa in Monitor mode on **one supported Intune-enrolled Mac** running
macOS 14 or later. Its device object must be the sole direct member of a static Entra
security group.

- Before live steps, get separate approval for the exact tenant, group, device
  and delegated operator account. Confirm existing [Graph consent and Intune
  permissions](#graph-access) for each operation.
- Use PowerShell 7.6+ with [Microsoft.Graph.Authentication](#graph-access)
  installed. Open the extracted kit root or a reviewed checkout containing
  the vendored Santa PKG and verification receipt.

### 1. Preview and apply the prerequisite profiles

Fill in the values once. Keep this PowerShell window open through publication.
The scripts generate profiles and pass receipts and reports between steps
automatically. Steps 1–3 require no manual file work.

Preview locally without signing in.

```powershell
$target = @{
    TenantId           = '<tenant-id>'
    PilotGroupId       = '<static-security-group-object-id>'
    ExpectedDeviceName = '<exact-device-name>'
    ExpectedAccount    = '<operator-upn>'
}
$groupName = '<exact-group-display-name>'
$organization = '<organization-for-profile-payloads>'
./scripts/Invoke-SantaIntuneProfiles.ps1 @target -ExpectedGroupDisplayName $groupName -Organization $organization
```

With approval, confirm the preview shows the intended target, then apply.

```powershell
./scripts/Invoke-SantaIntuneProfiles.ps1 @target -ExpectedGroupDisplayName $groupName -Organization $organization -Apply -Confirm
```

### 2. Read exact-device status

Let the Mac check in. Run the command and sign in with the same tenant
and account when prompted.

```powershell
$status = ./scripts/Get-SantaIntuneProfileStatus.ps1 -TenantId $target.TenantId -ExpectedAccount $target.ExpectedAccount -ExpectedDeviceName $target.ExpectedDeviceName
$status.summary | Format-List deliveryReadiness, failures
```

**Proceed only when `summary.deliveryReadiness` is `True`** for System
Extension, TCC/PPPC, Service Management and Monitor configuration.
Notifications are optional. If false, stop and [check the failures](#profile-delivery-failures).

### 3. Preview and publish the pinned PKG

If the report is over 30 minutes old, repeat [step 2](#2-read-exact-device-status).
The local preview checks the PKG and verification receipt against the release
lock and rechecks the target, report freshness and readiness before sign-in.

```powershell
./scripts/Invoke-SantaIntunePackage.ps1 @target -ExpectedPilotGroupName $groupName
```

After a successful preview and separate approval for publication, confirm
the one-Mac target and publish.

```powershell
./scripts/Invoke-SantaIntunePackage.ps1 @target -ExpectedPilotGroupName $groupName -Apply -Confirm
```

If interrupted, [review the app before retrying](#interrupted-publication).

### Optional installation check

Run this in the **same PowerShell session** as publication. It reuses the
publisher's Graph session and leaves assignments unchanged.

```powershell
./scripts/Get-SantaIntuneAppStatus.ps1 -TenantId $target.TenantId -ExpectedAccount $target.ExpectedAccount
```

For `awaiting-report`, check again after the Mac checks in. For `reported`,
review install state, version and freshness under `observation`.

### 4. Verify on the Mac

After Intune reports the app installed on the exact pilot Mac, copy only
`scripts/Test-SantaEndpoint.sh` from the trusted, pinned management kit or
reviewed checkout to that Mac. On the Mac, run this from the directory
containing the copy:

```zsh
/bin/zsh ./Test-SantaEndpoint.sh 2026.8 "$HOME/.santa-pilot-evidence"
```

The script checks Santa's version, Monitor mode, doctor output, and system
extension. It may ask for administrator approval. Keep the private timestamped
directory under `$HOME/.santa-pilot-evidence/`, including `receipt.txt` and
`SHA256SUMS`, alongside the Intune receipts. A passing check establishes local
Santa health. Use Intune's exact-device installation status for delivery proof.

### 5. Close out the pilot

If keeping the pilot, retain Monitor mode and the existing assignments scoped
to the one pilot Mac. Keep the decision, Intune receipts and local evidence
private. For separately approved teardown, follow [Safe rollback](#safe-rollback).

### Graph access

The scripts check these existing delegated Graph scopes. Local previews need no Graph access.

| Operation | Delegated Graph scopes |
| --- | --- |
| Apply prerequisite profiles | `DeviceManagementConfiguration.ReadWrite.All`, `Group.Read.All` |
| Read exact-device profile status | `DeviceManagementConfiguration.Read.All`, `DeviceManagementManagedDevices.Read.All`, `Device.Read.All`, `Group.Read.All` |
| Publish the PKG | `DeviceManagementApps.ReadWrite.All`, `DeviceManagementManagedDevices.Read.All`, `Device.Read.All`, `Group.Read.All` |

If the Graph module is missing, install it from PowerShell:

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
```

The profile and status scripts use Microsoft Graph. Package publication uploads
through the Intune-provided content storage URL. This path requires no customer
Azure subscription or resource group, Azure CLI, azd, GitHub, CI, Pester, or
Python at deployment time. Defender, Workshop, and sync services are optional.

### Profile delivery failures

The publisher checks the tenant, account, group, and sole macOS member and
reads back the pilot-only assignments. It writes the exact profile object IDs
to `.azure/azd-santa/intune-profiles-receipt.json`. Payload drift requires a
separate reviewed `-AllowProfileUpdate`. The receipt records package status as
`unknown`.

The collector reads the group, device and exact profiles from the apply
receipt without requesting a device sync. In
`.azure/azd-santa/intune-profile-status.json`, each required profile needs
a successful configuration state on the bound Intune device and a matching
success row reported after the profile's last modification, with no failed
or error count.

If readiness is false, use `summary.failures` to choose the next check:

- `profile:<id>:pilot-device-state` means the bound Mac's configuration states
  lack exactly one entry for the profile's `objectId`.
  `profile:<id>:fresh-device-status` means there is no single qualifying
  delivery row. Check `deviceStatuses` for exactly one row whose ID ends in
  `_<objectId>_<managedDeviceId>` and whose device name matches exactly. Check
  that its status is `compliant`, `succeeded` or `remediated` and its
  `lastReportedDateTime` is at or after the profile's `lastModifiedDateTime`.
  Wait for normal check-in and rerun only the status read when the only
  remaining issue is an expected missing or stale check-in record.
- `profile:<id>:<state>` (for example, `profile:tcc:failed`) reports the
  exact-device configuration state when it is neither `succeeded` nor
  `remediated`. `profile:<id>:overview` flags a positive `errorCount` or
  `failedCount` in the profile overview. Inspect the profile's reported
  status for the bound Mac in Intune, including any matching delivery row
  with an unsuccessful status. Investigate reported errors before proceeding.
- For `pilot-device:binding`, compare the group member ID with the Mac's
  Entra object ID and check its Entra device ID, Intune managed device ID,
  and macOS identity against the intended pilot Mac. For
  `profile:<id>:assignment`, check that the receipt's pilot group is the sole
  target and `assignment.exactPilotOnly` is true. For
  `profile:<id>:ownership`, check the receipt's profile object and the exact
  display name `Santa <release> - <id>` and description
  `[azd-santa:<release>:<id>] Template-owned Intune profile.` For
  `profiles:exact-set` or `profiles:unique`, compare
  the receipt and report profile IDs with `profiles/manifests/baseline.json`
  and check for duplicates. For `release:lock`, compare the receipt and report
  release with `package/santa.lock.json`. Stop and investigate any mismatch.

Keep publication blocked until a fresh report passes the gate. Never infer
delivery from assignment, reuse a stale report, widen the pilot group, reapply
profiles, or change account or device scope to clear a failure.

If the device configuration state lookup returns HTTP 429, the collector
queries `getConfigurationPoliciesReportForDevice` once for the bound enrollment.
The read-only POST must return a complete report within 50 rows. Status format
1.3 records these rows under `pilotDevice.configurationPoliciesReport` and
counts zero legacy device configuration states. Format 1.2 remains valid.
Each required policy needs one exact ID and name match with numeric
`PolicyStatus` 2 and `ReportStatus` `Succeeded`. A mismatch produces
`profile:<id>:device-policy-report`. Only the separate device status row
establishes freshness. Template version and report event time do not.

### Interrupted publication

If package publication was interrupted, confirm the exact pilot target and
refresh the read-only profile report if its 30-minute window has expired. A
rerun under the same approval can verify an already published app when its
ownership, package metadata, and assignment match. It can resume an exact
owned, unassigned app with no content versions or one content version with no
staged file. If there is already a staged file, more than one content version,
or an ownership or assignment mismatch, stop and review the recorded app
object. Leave it in place for review.

Apply rechecks the signed-in identity and one-device target before any write.
It commits the PKG through Intune and verifies one unfiltered Required
assignment to the pilot group. A matching published app produces a
`verified-existing` receipt based on ownership and Intune metadata.
The receipt is written to `.azure/azd-santa/intune-package-receipt.json`.

Custom input locations are supported through `-PackagePath`,
`-PackageVerificationReceiptPath`, and `-ProfileStatusPath`. If omitted, the
script uses `package/vendor/santa-2026.8.pkg`,
`package/verification/santa-2026.8.json` (both selected by the release lock),
and the direct collector's default report in this kit or checkout.

### Mac verification details

Santa 2026.8 build 244 can return doctor exit `1` with sync disabled and
no reported errors. For the pinned build, the script records that exit and
`doctorDisposition=known-sync-disabled-exit` in the receipt directory after
verifying the version, system integrity and configuration. Monitor mode
and the active Santa extension are still required.

#### Repeat the baseline receipt check

This check is optional. With authorization, use existing Intune access and
built-in macOS tools.
Keep identifiers, reports and raw output private and outside Git.

1. Match the Mac serial to the exact Intune enrollment. Rerun the
   group-scoped `./scripts/Get-SantaIntuneProfileStatus.ps1` command from
   [step 2](#2-read-exact-device-status) with the same target. Verify the one-Mac
   scope and confirm `summary.assignmentProven` and
   `summary.deliveryReadiness` are true. To reproduce the full evidence,
   check for five compliant rows, including optional notifications.
   Notifications remain optional for package readiness.
2. For each receipt object, read `GET /v1.0/deviceManagement/deviceConfigurations/{id}`
   in Microsoft Graph. Record the version, match `lastModifiedDateTime` to
   the report and compare the Base64-decoded `payload` with the deployed
   XML, ignoring only trailing CR and LF characters.
3. On the Mac, run `system_profiler SPConfigurationProfileDataType`. Match
   all five payload identifiers and UUIDs to the deployment XML. Compare
   all ten settings, including PPPC and background service management.
   Normalize OpenStep quoting and typed values against the XML before
   comparing nested dictionaries and arrays.
4. Use `plutil -p` on the Santa plist under `/Library/Managed Preferences/`.
   In `com.northpolesec.santa.plist`, compare the values of `ClientMode`,
   `EnableSilentMode`, `ModeNotificationMonitor` and `StaticRules` (all
   seven rules) with the deployment XML. Pair the results with the local
   health check above.

Leave missing or mismatched evidence pending. A match establishes baseline
receipt only. It cannot prove identical on-device bytes, every OS grant,
a transition between revisions or provider compatibility.

### Safe rollback

For separately approved teardown, match the recorded tenant, pilot group,
device, and release. Use the exact profile object IDs and, if an app exists,
the exact Intune app ID. Verify ownership against the recorded release and
ownership markers. Stop on missing or mismatched IDs, ownership, or scope.
Display-name similarity is never sufficient.

- **Independently confirmed never uploaded.** There is no pilot app
  assignment to remove. The profile receipt's `unknown` status, a missing
  package receipt, and an absent Intune app do not prove the PKG was never
  uploaded. A separate Santa installation on the Mac is still possible.
- **Package present or status unknown.** Resolve the package state before
  cleanup. For a present app, first remove only its approved pilot assignment.

If Santa is installed, verify ownership and obtain the applicable uninstall
approval, including for a separately installed copy. Confirm that the approved
removal profile reached the Mac and lifted any non-removable system extension
constraint before using Santa's maintained uninstall instructions for the
installed release.

Before removing any remaining required profile in either case, retain local
evidence from the exact pilot Mac that both the Santa package and system
extension are absent. Keep the required profiles if either is present or
unknown. Intune request acceptance, an absent app, and assignment changes do
not establish local absence. After verification, remove the approved owned
profiles in reverse deployment order using only the recorded object IDs.

This guide supplies no automated deletion or app uninstall commands and grants
no additional authority.

## Stage and deploy a pilot group with azd

Use a dedicated, existing Entra static device security group for this pilot.
The group can be empty during staging. Select the intended Intune tenant,
delegated operator, group ID and exact group and device names. The staged
objects are named for the group so they can coexist with the earlier pilot.

From the template root, set these values in the selected azd environment.
Replace the values in angle brackets with the approved selections.

```powershell
azd env set AZD_SANTA_PILOT_GROUP_ID '<group-guid>'
azd env set AZD_SANTA_PILOT_GROUP_NAME '<exact-group-display-name>'
azd env set AZD_SANTA_INTUNE_DEVICE_NAME '<exact-enrolled-device-name>'
azd env set AZD_SANTA_INTUNE_ACCOUNT '<delegated-operator-upn>'
azd env set AZD_SANTA_ORGANIZATION '<organization>'
azd env set AZD_SANTA_PILOT_PHASE stage
azd up
```

Staging creates or verifies the five unassigned Monitor profiles and the
pinned, unassigned Intune PKG app. Leave the legacy deployment and health
publication flags disabled in this phase. Stage receipts in
`.azure/<environment>/` record object IDs and have separate filenames from
deployment and readiness receipts. Staging creates the root resource group
and provisions Intune objects without assigning anything to devices.

For the Intune phase in an already authenticated PowerShell process, the
same hook accepts `./scripts/Post-Provision.ps1 -UseExistingSession` with the
selected azd settings. Use an approved delegated Graph session for the selected
account, tenant and required scopes. The app publisher checks that session
before making requests. Running the hook directly does not provision ARM
resources. Keep access tokens in the authenticated process.

After enrollment, add only the selected Mac to the group. Switch the same
azd environment to deployment and run it again.

```powershell
azd env set AZD_SANTA_PILOT_PHASE deploy
azd up
```

The hook verifies the one-device target, assigns the group-scoped profiles,
and reads exact-device status. The app stays unassigned while readiness is
unproven. Review the status and rerun `azd up` after the device checks in.
The publisher rechecks current enrollment and the fresh report before
assigning the already uploaded app. Keep the standalone quickstart for
operators using Intune without an azd environment.

After app assignment, check the exact Mac's Intune app report from an
approved delegated Graph session. The command reads the two receipts from
the selected environment and verifies the current group, enrollment, app,
and required assignment before requesting the inline report.

```powershell
./scripts/Get-SantaIntuneAppStatus.ps1 -TenantId '<tenant-guid>' `
    -ExpectedAccount '<delegated-reader-upn>' -EnvironmentName '<azd-environment>'
```

Use `DeviceManagementApps.Read.All` for app reads. If the pilot session
already has `DeviceManagementApps.ReadWrite.All`, it needs no additional
app grant. Both cases require `DeviceManagementManagedDevices.Read.All`,
`Group.Read.All` and `Device.Read.All`. The command does not sign in,
request consent, change assignments or create an export job.
`awaiting-report` means Intune has no row for that exact enrollment. A
`reported` result includes Intune's numeric install state, version and raw
timestamp. A row is recent after the assignment receipt only when its
explicit-offset timestamp falls within 24 hours and follows a receipt for
a newly written assignment. A timestamp without an offset or a receipt
from verification alone leaves freshness unknown. Use the native Mac
health check separately.

For a sync pilot, select one provider. Workshop supplies the hosted backend
and requires a qualified tenant-generated configuration. The separately
provisioned Azure Zentral project is the self-hosted alternative. See the
[sync qualification steps](sync-profiles.md) before attaching either
provider to this pilot. Compare Intune delivery with native health and the
selected provider's last sync before treating monitoring as operational.

If staging reports an interrupted upload, keep the stage receipts. In the
selected Intune tenant, locate the unique app with the group's ID suffix and
match its object ID against the retry error or stage receipt. Verify its
`azd-santa` notes, release and digest. Verify it has no assignments.
If its committed package already matches, rerun stage to read it back. If
Intune still shows uncommitted content and its outcome is uncertain, preserve
the object ID and status. A separately approved Intune admin can remove that
exact unassigned app and rerun stage. Leave any assigned, shared, or uncertain
object in place. Do not edit the stage receipt to point to another object.

Run one rollout at a time for the pilot group across hosts and sign-in
sessions. Keep group membership and existing assignments stable during
rollout. The hook uses a named lock on the operator host, including across
Windows sign-in sessions. Intune reads and writes are separate requests.
The hook rechecks target and assignment state before each write, so stop
the rollout before making tenant changes in another session or tool.

## Offline preparation and optional azd lifecycle

AZD provisions one tagged, otherwise empty resource group for its subscription
deployment lifecycle. Live Intune and Defender operations use opt-in hooks.
Use the receipt-bound cleanup plan and separate endpoint removal evidence for
teardown.

```powershell
./scripts/New-SantaProfiles.ps1 -Organization 'Example Corp'
./scripts/New-DeploymentPlan.ps1 -Organization 'Example Corp' -PilotGroupId '<pilot-group-object-id>'
./scripts/Test-SantaTemplate.ps1
```

The plan's zero GUID is a non-deployable placeholder. The vendored package
and verification receipt came from the pinned macOS verification
[run 36271914240](https://github.com/nathanmcnulty/azd-santa/actions/runs/36271914240).
The upstream license and notices are in `third_party/santa-2026.8/` and
`THIRD_PARTY_NOTICES.md`.

For release-maintenance inspection, download and hash-check on Windows with:

```powershell
./scripts/Get-SantaPackage.ps1 -AllowUnverifiedPlatform
```

For a new release, run the same script on macOS without
`-AllowUnverifiedPlatform` before updating the vendored asset and receipt. It
requires PowerShell 7.6+, `pkgutil`, Gatekeeper, and notarization checks. The
working receipt at `.azure/azd-santa/package-verification-receipt.json` binds the
release, package hash and metadata, Team ID, and installer certificate. An
online-only notarization ticket establishes only online validation.

For readback when interactive sign-in is unavailable, `-UseExistingSession`
requires an approved delegated Graph session for the selected tenant and
account with `DeviceManagementConfiguration.Read.All`,
`DeviceManagementManagedDevices.Read.All`, `Device.Read.All`, and
`Group.Read.All`. The collector stops without prompting if the session or
any read scope is missing. Check the context with `Get-MgContext`.

An interrupted package publication resumes an uncommitted app only when its
ownership marker, release, hash, and unassigned state match exactly. Graph
exposes the committed file name, size, and upload state. The
`verified-existing` receipt relies on that metadata and the ownership marker
for remote content identification.

Generate a non-mutating cleanup plan from the exact profile object IDs recorded by the apply receipt:

```powershell
./scripts/New-CleanupPlan.ps1
```

The cleanup planner works only with a separately established `not-uploaded` package status. The profile publisher now records `unknown` and cannot supply that proof. The planner rejects missing or duplicate profile IDs, assignment-group drift, release drift, and package-present teardown. Package or endpoint removal requires separate evidence before profile cleanup can safely proceed.

The local endpoint collector accepts an optional expected version and evidence
root. Failed runs retain partial evidence and a failed receipt. The collector
keeps the enrollment status and Santa health checks. It omits the full Mac
configuration-profile inventory. Review the evidence before sharing it.

### Optional remote health verification

Start with the [local Mac check](#4-verify-on-the-mac) when you can reach the
pilot Mac. If the Intune health script is already assigned, use the readback
command below. Both options reuse the existing pilot setup.

For remote health collection, choose one approved channel on an already
configured pilot. Run its commands directly from the reviewed checkout.
These commands leave the Santa profiles and package assignments in place.

**Intune health script.** With separate approval to publish and assign the
health script, use the exact one-member group and Mac.

```powershell
./scripts/Publish-SantaIntuneHealthScript.ps1 `
  -TenantId '<tenant-id>' -PilotGroupId '<entra-device-group-guid>' `
  -ExpectedGroupDisplayName '<exact-group-name>' `
  -ExpectedDeviceName '<exact-intune-device-name>' `
  -ExpectedAccount '<intune-admin-upn>' `
  -EnvironmentName '<evidence-label>' -Apply -Confirm
```

**Defender Live Response.** With separate approval for the library upload
and the exact machine action, use the existing approved Azure CLI session.

```powershell
./scripts/Publish-SantaLiveResponseScript.ps1 `
  -ExpectedTenantId '<tenant-id>' -ExpectedAccount '<mde-admin-upn>' `
  -EnvironmentName '<evidence-label>' -Apply -Confirm
./scripts/Invoke-SantaLiveResponseHealth.ps1 `
  -ExpectedTenantId '<tenant-id>' -ExpectedAccount '<mde-admin-upn>' `
  -MachineId '<40-character-mde-machine-id>' `
  -ExpectedMachineName '<exact-mde-machine-name>' `
  -EnvironmentName '<evidence-label>' -ReuseReceipt -Apply -Confirm
```

The label groups the private receipts. Use the same label when publishing
and reading results. In an existing azd environment, previously enabled
hook flags persist. Use the direct commands for health-only work.

The Intune publisher uses the beta `deviceShellScripts` API, runs the script as
System, assigns it only to the verified one-member macOS pilot group, and
requires the existing delegated scopes `DeviceManagementScripts.ReadWrite.All`,
`DeviceManagementConfiguration.ReadWrite.All`,
`DeviceManagementManagedDevices.ReadWrite.All`, `Group.Read.All`, and
`Device.Read.All`. Readback uses `DeviceManagementScripts.Read.All`,
`DeviceManagementManagedDevices.Read.All`, `Group.Read.All`, and
`Device.Read.All`.

Defender Live Response uses Azure CLI's cached browser/WAM session,
the legacy `https://api.securitycenter.microsoft.com` token audience required by
the current API, and the `https://api.security.microsoft.com` REST endpoint. It
requires `Library.Manage`; automatic execution requires `Machine.LiveResponse`.

When Intune has not reported a revised configuration profile,
`scripts/live-response/Get-SantaProfileState.sh` can be published through the
same guarded Defender library publisher and run against the exact Mac. With
no arguments its presence flags are independent inventory searches. They can
come from different profiles. `result=passed` only means both reads succeeded.

For an optional local check, pass one non-sensitive outer `PayloadIdentifier`
from the trusted configuration preview or receipt, for example
`Get-SantaProfileState.sh com.contoso.santa.configuration`. Never pass profile
contents or credentials. The script reuses the XML read and adds only
`configurationProfileMarker`.

- `match` requires a unique device-level Configuration profile with that exact
  identifier and known outer UUID, containing a Santa item with the corresponding
  `.settings` identifier, payload type and known inner UUID.
- `mismatch` means the supported device inventory lacks that combination.
- `unknown` covers ambiguous markers, unsupported or malformed inventory,
  missing device scope, invalid arguments and parser or XML read failures.

If the expected Santa item appears under a different outer profile, the check
reports `mismatch` even when the item identifier and UUID match. The Intune
Monitor pilot Mac reported both expected inner markers and neither expected
outer marker, while the owned profile in Intune matched the preview. Keep
the mismatch in the receipt and use Intune's exact-device reporting to
investigate delivery. Do not change or reinstall profiles solely to obtain a
marker match.

The check uses [profiles(1)](https://keith.github.io/xcode-man-pages/profiles.1.html)
XML output and the device dictionary and item layout seen in
[Uber's Chef helper](https://github.com/uber/client-platform-engineering/blob/main/chef/cookbooks/uber_helpers/libraries/node_utils.rb).
Stable markers can survive revisions. They cannot establish delivered settings,
revision, Intune delivery, package readiness or real-Mac health. The existing
one-device Monitor hold remains in effect.

After Intune has processed the assignment, collect its exact-device execution
result without changing tenant state. `postprovision` does this once; this
command refreshes the result after a later check-in:

```powershell
./scripts/Get-SantaIntuneHealthStatus.ps1 `
  -TenantId '<tenant-id>' `
  -ExpectedAccount '<intune-reader-upn>' `
  -EnvironmentName '<evidence-label>' -UseExistingSession
```

The collector verifies the publication hash, the one-member pilot group, the
Entra-to-Intune device binding, the unfiltered assignment, and the script's
`deviceRunStates` record. Its private `.azure/<environment>/santa-intune-health-result.json`
receipt is `passed` only when a successful run contains the expected computer
name, Santa version, and pass marker, and the endpoint captured it after the
script's last update and within the last 24 hours. Use
`-MaximumEvidenceAgeHours` to choose a window from 1 to 168 hours.

If Santa's sync preflight times out, the script records
`syncPreflight=timed-out` and still checks the Endpoint Security extension.
`endpointSecurity=active` confirms the expected team and extension state;
the timeout still yields a failed overall health result.

For Defender Live Response, the private action receipt retains a structured
`healthFailure` summary when a bound Santa health script reports a recognized
failure. It records the capture time, reason, and observed local checks. The
overall action remains `command-failed` and the successful health result is
only written when the script passes.

- `stale` means a valid successful capture exceeded that window.
- `invalid-evidence` means an otherwise successful result has missing,
  malformed, future, or mismatched timing evidence.
- `pending` means Intune has yet to report a run of the current script.
- `failed` means the reported run did not meet the script's success criteria.

The receipt preserves the reported run and includes `collectedUtc`,
`maximumEvidenceAgeHours`, and `captureAgeSeconds` when the capture time can
be parsed. The age comes from the endpoint capture, even when Intune recently
updated its run record or the device checked in.

The script writes no persistent files when run through either managed channel.
The Live Response result is downloaded immediately into the selected AZD
environment under `.azure/`. It includes the computer name, capture time,
enrollment state, Santa version, Monitor-mode status, doctor output, Endpoint
Security extension state, and an explicit pass/fail boundary. It intentionally
omits the full profile inventory to avoid collecting unrelated organization
settings.

For testing only, an operator can still upload the script to the Defender
library and run `run Get-SantaHealth.sh` manually. That fallback is not part of
the AZD deployment contract.

Keep these checkpoints separate:

1. Intune profile/app delivery state.
2. Local package version and receipt.
3. Active Endpoint Security extension and effective Full Disk Access.
4. `santactl status` and `santactl doctor` health.
5. Sync completion, when configured.
6. A controlled execution's observed decision.

For the current one-device pilot, Intune reported the package installed. A
subsequent Defender Live Response action retained a successful result for the
exact MDE machine: the script identified `C02GF7BBQ6L4`, verified Santa `2026.8`
in Monitor mode, confirmed no doctor configuration errors, and confirmed the
Santa Endpoint Security extension was activated and enabled. Intune subsequently
reported a successful health-script run on the bound pilot managed device at
`2026-09-22T06:41:26Z`, with the same computer name, Santa version, Monitor
status, doctor output, and activated Santa extension. Preserve sync and
controlled-rule evidence as separate gates.

Removing Santa requires the inverse safety order: remove any non-removable system-extension constraint as part of an approved removal profile, use the upstream-supported uninstall procedure, verify extension/package removal, and only then remove remaining template-owned profiles. Never delete unrelated Intune objects by display-name similarity.

## Build the Intune-only pilot ZIP offline

Maintainers need PowerShell 7.6+ and Git 2.45+ to build the ZIP. From the
repository root, run the following command to build from a reviewed local commit.

```powershell
./scripts/New-SantaIntunePilotZip.ps1 | Format-List Path,SHA256,Commit
```

The command uses committed files at `HEAD`. To select another reviewed commit
already present locally, pass `-Revision <commit-sha>`. The command uses this
checkout's validator to check the ZIP's PKG and receipt against its lock. It
prints the source commit, ZIP path under `out/`, and SHA-256. An existing ZIP
is preserved. Use `-Name <name>.zip` if you need a second copy.

Record the source commit, exact ZIP filename, and SHA-256 from the build
output. Share the filename and SHA-256 separately from the archive through a
trusted channel so the operator can [verify and extract the kit](#verify-and-extract-the-pilot-kit).
Operators can use the extracted ZIP without Git.

On Linux or macOS, run these commands from the same checkout to compare ZIP
digests across time zones with the same toolchain:

```sh
TZ=UTC pwsh -NoProfile -Command './scripts/New-SantaIntunePilotZip.ps1 -Name pilot-utc.zip | Format-List Path,SHA256,Commit'
TZ=Pacific/Auckland pwsh -NoProfile -Command './scripts/New-SantaIntunePilotZip.ps1 -Name pilot-auckland.zip | Format-List Path,SHA256,Commit'
```

The printed SHA-256 values should match. Compression output can vary across
toolchain versions.
