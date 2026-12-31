# azd-santa

Azure Developer CLI template for preparing and, in later authorized phases, deploying [North Pole Security Santa](https://github.com/northpolesec/santa) to Intune-managed macOS devices.

## Run the one-device Intune Monitor pilot

Use [`azd up` to stage and deploy the pilot group](docs/deployment.md#stage-and-deploy-a-pilot-group-with-azd).
Stage the Monitor profiles and Intune app before enrollment. Once the dedicated
Mac joins the group, deploy through the same azd environment. The app assignment
follows verified prerequisite profile delivery.

If you already have Intune and one enrolled pilot Mac,
[verify and extract the supplied pilot kit ZIP](docs/deployment.md#verify-and-extract-the-pilot-kit),
then open `START-HERE.md` and run the pilot from the extracted folder.
Maintainers can [build the ZIP offline](docs/deployment.md#build-the-intune-only-pilot-zip-offline).
If you already have a reviewed checkout with the vendored Santa PKG and
verification receipt, use the
[standalone Intune quickstart](docs/deployment.md#intune-only-monitor-pilot).

This path needs PowerShell 7.6+, the Microsoft Graph Authentication module, and
approved Intune access. It runs without azd, Azure CLI, an Azure subscription or
resource group, Defender, Workshop, sync compute, GitHub, or CI at deployment
time.

## Optional one-Mac Zentral pilot

For [guided setup](zentral/README.md), use the full checkout on Linux or
macOS with azd 1.40+ and PowerShell 7.6+. Run these commands from the root.

```sh
cd zentral
azd up
```

Choose fresh setup or policy recovery and enter the administrator’s sign-in
name. The guide starts a billable VM and a restricted dashboard only after
you confirm. Enrollment and Intune changes are separate.
For [day-to-day administration](zentral/manage.md), run
`pwsh -File ./Manage.ps1 school` from that folder with your environment name.

[Connect the pilot Mac to Zentral](docs/zentral-quickstart.md) for a temporary
Entra sign-in and sync check. Setup can register the app and preapprove sign-in
for one operator. Connect using your existing Intune
deployment and restore the original Monitor configuration when finished.
This lab uses a billable Azure VM and requires the full checkout.

## Proposed product shape

### Required: deployment-only baseline

- Acquire a pinned upstream Santa release package, verify its digest and signing/notarization state, and upload it to Intune as a macOS PKG app.
- Deploy the required System Extension and TCC/PPPC Full Disk Access profiles before the package.
- Deploy Service Management/background-item and Santa configuration profiles, plus optional notification settings.
- Start in Santa **MONITOR** mode.
- Use small bootstrap/failsafe static rules only; do not pretend static MDM rules are a scalable policy service.
- Verify `santactl status`, system-extension activation, configuration receipt, version, and MDM installation state.

The deployment-only path must work without Azure compute, a sync server, GitHub, or Azure DevOps.

### Optional: central telemetry and rules

Santa’s native sync protocol is the correct central path for event upload, settings, and rule download. Offer profiles rather than forcing one server:

1. **Self-hosted Azure backend** — the current development focus: a pinned community Zentral core backend on a VM, followed by an equivalent Container Apps test deployment and cost comparison.
2. **Existing compatible server** — integrate after version/protocol validation.
3. **Workshop integration** — the official managed-service option when an external service is appropriate.

For Git-backed operation, normalized Santa events produce deterministic candidate rule manifests. GitHub or Azure DevOps pull requests carry the proposed rule changes. Human approval gates publication to the selected sync server. Telemetry or AI output must never become an allow rule directly.

The optional [private VM installation](experiments/vm/README.md) automates host
provisioning and backend setup through azd. Its selected private server tests
are separate from native Mac and production acceptance. Start with the
[backend status and remaining gates](docs/backend-status.md); the default
Intune path still needs no backend or Azure compute.

The next stage is [real-server qualification](docs/server-qualification.md),
including a private core-only Zentral build experiment. This is development
tooling, not yet the simple supported backend deployment offered to admins.

## Recommended architecture

```text
Intune
  |-- required macOS profiles
  |-- pinned signed/notarized Santa PKG
  `-- health/installation reporting
                 |
            Santa MONITOR
                 |
       optional native sync protocol
                 |
      Workshop / Zentral / Azure profile
                 |
       events + fleet/rule inventory
                 |
       deterministic candidate engine
                 |
      GitHub PR or Azure DevOps PR
                 |
       approval + protected branch
                 |
           rule publication
                 |
         client sync + verification
```

## Important design constraints

- The upstream signed and notarized release should be the default. Building a deployable custom Santa package requires macOS build infrastructure, Apple Developer signing/notarization, and system-extension entitlements; an ad-hoc build that requires disabling SIP is for development only.
- MDM profiles must arrive before the installer to prevent approval prompts and an inactive system extension.
- Santa’s Endpoint Security extension requires Full Disk Access. Exact Team IDs, bundle IDs, and code requirements must be pinned to the selected release/source and revalidated on upgrades.
- Monitor mode permits unknown binaries while recording them; Lockdown changes the default decision and must be a separate, manually approved promotion.
- Santa intentionally does not provide equivalent script control to Windows App Control. The product must state this coverage difference.
- Static rules are acceptable for bootstrap and failsafe access. Fleet telemetry and dynamic rules require a compatible sync server.
- The current North Pole Santa sync protocol and release compatibility must be validated. Older community servers may implement an earlier JSON/v1 protocol while current Santa supports newer protobuf behavior.
- AI may summarize and cluster events, but cannot authorize a Team ID, Signing ID, certificate, CDHash, path, or CEL rule.

## Starting documents

- [Starting prompt](STARTING_PROMPT.md)
- [Execution plan](EXECUTION_PLAN.md)

## Implemented offline slice

The current slice pins Santa `2026.8` (`2026.8.244`) and its standard upstream PKG, generates the ordered baseline mobileconfig files, validates their structure and identity bindings, emits exact Microsoft Graph request shapes as a non-mutating deployment plan, binds deployable package readiness to a macOS verification receipt, produces exact-ID cleanup plans, binds read-only delivery evidence to the one authorized Intune managed device, checks endpoint-state fixtures, and exercises clean-sync behavior against a local fixture adapter.

```powershell
azd init -t nathanmcnulty/azd-santa
cd azd-santa
azd hooks run preprovision
```

## Upgrade an existing project

Use the reviewed target release to preview and apply a local file upgrade.
The helper preserves azd environment and ownership state. See
[standalone upgrades and release notices](docs/solution-upgrades.md).

## Management and development prerequisites

Maintained PowerShell management scripts and modules require PowerShell **7.6 or
later** on a supported management host. Development tests require **Pester 6.2 or
later**; CI installs and imports exactly Pester 6.2.0 and selects hash-verified
64-bit PowerShell 7.6.6. Import the intended Pester version before running tests.
Install Python 3 on the management host for profile validation. The postprovision
hook accepts either `python3` or `python` on PATH.

The Mac endpoint evidence collector remains a native zsh script, and the
self-contained Intune/Defender scripts remain native Bash. They do not require
PowerShell on the endpoint. Acquiring a new verified PKG still requires macOS
and its Apple verification tools, with PowerShell 7.6+ for Get-SantaPackage.ps1.

For direct local validation, run the scripts from this checkout:

```powershell
Install-Module Pester -RequiredVersion 6.2.0 -Scope CurrentUser
Import-Module Pester -RequiredVersion 6.2.0 -Force
$PSVersionTable.PSVersion
Get-Module Pester | Select-Object Name, Version, Path
./scripts/New-SantaProfiles.ps1 -Organization 'Example Corp'
./scripts/New-DeploymentPlan.ps1 -Organization 'Example Corp' -PilotGroupId '<pilot-group-object-id>'
./scripts/Test-SantaTemplate.ps1
Invoke-Pester ./tests -CI
```

After deployment, use the [local Mac verification step](docs/deployment.md#4-verify-on-the-mac)
to collect private health evidence. For remote verification, see the optional
[Defender Live Response path](docs/deployment.md#remote-verification-with-defender-live-response).

For repeatable AZD deployment, the same self-contained script can be published
and assigned through Intune and published/executed through Defender Live
Response by the `postprovision` hook. Both channels are opt-in, bind to explicit
tenant, account, group, and device identities, and write environment-scoped
receipts. Manual upload or execution is only a development fallback.

Profile creation, exact-device status collection, and PKG publication can also
be enabled in `azd up`; see the [deployment guide](docs/deployment.md). The
unchanged upstream PKG and macOS verification receipt are vendored, so the
deployment path is independent of GitHub and macOS. PKG upload still waits for
required profiles to report ready on the exact pilot device.

The default hook path does not contact Intune or Defender unless the managed
deployment or health settings are explicitly enabled. `azd up` still provisions
one tagged, otherwise empty resource group required by AZD's lifecycle; it
does not create compute. See [deployment preparation](docs/deployment.md) and
the [Phase 0 evidence snapshot](docs/phase-0-evidence.md).

## Primary references

Optional sync and rule work is documented separately in the
[sync-provider setup and qualification guide](docs/sync-profiles.md) and the
[offline rule-candidate draft guide](docs/candidate-drafts.md). The local draft
generator does not publish rules or change the deployment baseline. Provider/Mac
qualification, approval and publication remain tracked in the backlog.
The [owned sync-profile publisher](docs/intune-sync-profile-publisher.md) is
default-off and requires separate explicit Apply; offline tests do not establish
Intune delivery or native Santa sync behavior.

- [Santa repository](https://github.com/northpolesec/santa)
- [Santa deployment: getting started](https://northpole.dev/deployment/getting-started/)
- [Install the Santa package](https://northpole.dev/deployment/install-package/)
- [System Extension profile](https://northpole.dev/deployment/profile-system-extension/)
- [TCC/PPPC profile](https://northpole.dev/deployment/profile-tcc/)
- [Santa configuration profile](https://northpole.dev/deployment/profile-configuration/)
- [Building Santa](https://northpole.dev/development/building/)
- [Santa sync protocol](https://northpole.security/docs/santa/features/sync)
- [Deploy macOS PKG apps with Intune](https://learn.microsoft.com/en-us/intune/app-management/deployment/add-unmanaged-pkg-macos)
- [Create an Intune macOS shell script with Microsoft Graph](https://learn.microsoft.com/en-us/graph/api/intune-devices-deviceshellscript-create?view=graph-rest-beta)
- [Assign an Intune macOS shell script with Microsoft Graph](https://learn.microsoft.com/en-us/graph/api/intune-devices-deviceshellscript-assign?view=graph-rest-beta)
- [Run a Defender Live Response command](https://learn.microsoft.com/en-us/defender-endpoint/api/run-live-response)

## License

Original work in this repository is released under the [Unlicense](LICENSE).
Santa remains licensed by North Pole Security under Apache-2.0, and its bundled
dependencies retain their respective terms. See [third-party notices](THIRD_PARTY_NOTICES.md).

## Status

In the September 2026 phase 0 pilot, the immutable upstream PKG passed SHA-256, installer-identity, Gatekeeper online-notarization, and package-metadata verification on macOS; the upstream artifact has no stapled ticket, so offline installability is not claimed. All five profiles reported remediated on the exact pilot Mac. The verified PKG was uploaded to Intune, published as `Santa 2026.8 (azd-santa pilot)`, and assigned Required only to the one-member pilot group. Intune reported the app installed on `C02GF7BBQ6L4` at `2026-09-22T00:37:18Z`. Defender Live Response verified that ASDF2 maps to `C02GF7BBQ6L4`, Santa `2026.8` is in Monitor mode, its doctor checks report no configuration errors, and the Santa Endpoint Security extension is activated and enabled. Intune also reported a successful run of the assigned health script on that exact Mac at `2026-09-22T06:41:26Z`.

A later restricted, one-Mac VM trial enrolled the Monitor-mode client, synced
one synthetic rule, and verified rollback and subsequent client behavior. The
HTTPS pilot was retired. Current profile delivery, supported provider
operation, and recovery remain separate qualification work.
[Backend evidence and remaining gates](docs/backend-status.md)

Saved package, assignment, required-profile and Mac-health artifacts can be inspected independently with the [local artifact inspector](docs/artifact-inspection.md) on PowerShell 7.6+. Its results describe artifact conformance; current Mac readiness stays pending until separately authorized service and endpoint evidence is collected.

The [self-hosted Azure public-sync spike](docs/azure-sync-spike.md) compares a pinned
maintained server with a minimal implementation and includes a loopback-only
synthetic HTTP harness. It selects no production server and enables no sync.
