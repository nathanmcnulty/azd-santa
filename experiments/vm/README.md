# VM-first Santa backend lab

Optional **private backend installation and host qualification**. Root
`azure.yaml` remains Intune-only; this nested project runs no root hooks,
publishes no profiles/rules, installs no Mac package and enrolls no devices.
The selected private VM passed cold installation, unchanged-source rerun, and
post-reboot protocol checks. A later cold `azd up` staged the certificate-only
service and verified disabled HTTPS with the backend running on loopback. The
same pilot completed trusted initial certificate issuance and was retired after
the test. A separate restricted, one-Mac Monitor pilot verified administrator
MFA, native sync, and rollback. [Installation results](../../docs/private-vm-installation.md)
[Held certificate evidence](https://github.com/nathanmcnulty/azd-santa/issues/64#issuecomment-7235611041)
[Native sync and rollback evidence](https://github.com/nathanmcnulty/azd-santa/issues/53#issuecomment-7234759659)

See [backend status](../../docs/backend-status.md) for the remaining rollout,
renewal, and recovery gates.
The user selected VM-first testing followed by a Container Apps comparison.

## Host and boundaries

This lab provisions an Azure VM with a persistent OS disk for Zentral, its
workers, and its data services. It has no Azure Functions app or hosting plan.
The [Y1 to FC1 migration](https://learn.microsoft.com/en-us/azure/azure-functions/migration/migrate-plan-consumption-to-flex)
applies to existing Functions apps. The VM remains Santa's private backend
qualification path while Container Apps parity is open.

- Ubuntu 24.04 LTS Gen2, immutable Marketplace image
  `Canonical:ubuntu-24_04-lts:server:24.04.202610160`.
- `Standard_B2als_v2`: two credit-based burstable vCPUs and 4 GiB RAM;
  32-GiB Standard SSD OS disk. Synthetic state lives on that persistent disk,
  not temporary storage. This does not prove Zentral fits in 4 GiB.
- Trusted Launch, Secure Boot/vTPM, password authentication disabled,
  platform-managed patching/assessment, managed boot diagnostics.
- Isolated VNet/subnet; priority-100 deny-all inbound, including VNet traffic.
  No inbound SSH, HTTP or HTTPS allowance, tunnel or public sync
  endpoint. Ubuntu's own SSH daemon may listen inside the guest but is blocked
  by the NSG.
- Standard IPv4 public IP for **explicit outbound** agent/update access, not
  ingress. The template requests no NAT gateway, Bastion, role assignment or
  managed identity. Subscription policies can add compliance resources; see the
  observed runtime identity below.
- Run Command uses the existing operator's Azure authorization and executes as
  root. This is privileged execution, not an untrusted upload API.
- No real device identifiers, credentials, certificates or telemetry are sent.

## Reproduce

Prerequisites: authenticated Azure CLI/azd normal browser/broker session, PowerShell
7.6+, and existing deployment/Run Command permissions in the selected subscription.
Do not grant new roles automatically or use device-code authentication.

From the repository root, validate offline first:

```powershell
Import-Module Pester -RequiredVersion 6.2.0
$PSVersionTable.PSVersion
Get-Module Pester | Select-Object Name, Version, Path
./scripts/New-DeploymentPlan.ps1 -Organization Contoso
./scripts/Test-SantaTemplate.ps1
Invoke-Pester ./tests -CI
az bicep build --file experiments/vm/infra/main.bicep --stdout
```

Use a fresh dedicated environment with a lowercase 2–32-character name. The
preprovision hook generates a throwaway RSA public key in memory for Azure Linux
provisioning, stores only its stable public artifact and disposes the private key
without exporting it. No SSH ingress or usable SSH private key is provided. A
user-supplied `SANTA_VM_SSH_PUBLIC_KEY` is preserved as an optional override.

```powershell
Set-Location experiments/vm
$subscription = '<explicit enabled subscription ID>'
$environment = '<unique-environment>'
az account show --subscription $subscription
azd env new $environment --subscription $subscription --location westus2 --no-prompt
azd env set SANTA_PRIVATE_BACKEND_INSTALL true --no-prompt
azd up --no-prompt
```

Check native command exit codes. Omit the opt-in flag (or set it to `false`) for
host-only qualification. The postprovision hook automatically performs pinned
Docker/Compose prerequisites, source/core build, digest-pinned dependencies,
fresh database staging, explicit fresh security-store admission, stopped app
container creation and the existing seven-container runtime unit. The listener
is not started until the runtime's admission checks pass. Machine finalization
then verifies source/image/VM identities and initialized readiness, creates the
receipt/binding and records `SANTA_OPERATOR_BINDING_PATH` in the selected azd
environment. No image ID, remote script or JSON assembly is required from admins.

### Optional Entra sign-in on a fresh VM

Before the first `azd up`, prepare the [single-tenant app and four settings](../../docs/operator-mfa.md#entra-operator-onboarding).
Use a POSIX workstation with PowerShell 7.6+ and Python 3 with `cryptography`
available under `python3 -I`. Save the four literal lines in
`~/.config/azd-santa/<environment>.entra` using a private editor. Use a
user-owned regular file with mode `0600`, no links, and a private parent directory.
Keep it outside the checkout and azd. Never put the values in shell history.

With backend installation enabled above, add these two flags before provisioning.

```powershell
azd env set SANTA_PRIVATE_HTTPS_ORIGIN true --no-prompt
azd env set SANTA_PRIVATE_ENTRA true --no-prompt
```

The hook checks the file locally before provisioning. On fresh submission it
seals the settings to a one-use guest key, bound to VM instance, HTTPS origin
and source bundle. Only ciphertext and public metadata travel through Run
Command. This trusts the selected Azure control plane and guest administrator.
Before generating the recipient key, the guest checks system Python for
`cryptography`. Only a fresh Entra install can refresh apt indexes and install
`python3-cryptography` if missing. A failed recheck stops submission.
The image probe checks Requests, OAuthlib and PyJWT with RS256 offline.
Keep the private file for local preflight on reruns. Reruns observe the
reserved job without updating credentials. The installer removes the key on
first use. An unused key under `/run` can remain until reboot.

The HTTPS edge stays held. Arrange a separately authorized trusted route and
register the exact callback before browser testing. Decide on recovery first.

- For a disposable Entra-only lab, skip local setup and use `/accounts/login/`.
  If you lose access, discard the lab.
- If you need local recovery, **bootstrap the local administrator below before
  the first Entra sign-in**. Test password and MFA access at
  `/accounts/login/?recovery=1` and sign out. The first successful Entra login
  closes bootstrap. Recovery requires an existing local account.

### Set up the first administrator

For a disposable certificate test, the nested azd environment can run
`Get-SantaHeldHttpsReadiness.ps1` and `Invoke-SantaHeldCertificateTrial.ps1`.
The live pilot verified the held response, stopped listener, and restored NSG.
See the [HTTPS edge instructions](../../docs/https-edge.md#held-certificate-qualification).

After installation, use an operator workstation that can reach the backend
through its configured trusted HTTPS route. This command opens the current
workstation's browser for password setup and MFA enrollment. The private
loopback-only installation needs a separately established operator route.

```powershell
./Invoke-PrivateBackendOperatorSetup.ps1 -EnvironmentName $environment -Mode bootstrap `
  -Username admin -Email admin@example.org -Reason 'Initial administrator'
```

Use the same environment name you passed to `azd env new`. Add `-WhatIf` to
check the local selection without contacting the HTTPS endpoint or submitting
a setup request. Before reserving an attempt, the command checks that the login
page is reachable over trusted HTTPS from your workstation. If that check fails,
restore the route and run the same command again. The command uses
the machine-produced binding and existing Azure CLI authorization. Setup is
explicit, so repeating `azd up` neither creates a new administrator nor issues
another link. For lost factors, use `-Mode recover -RecoveryAttempt <label>` and
the existing administrator's exact username and email. Keep the selected
environment's local attempt and checkpoints if the outcome is uncertain.
See [operator setup and recovery](../../docs/operator-recovery.md).

### Installer lifecycle

After verifying the Azure VM and deployment outputs, the postprovision hook
sets the VM shutdown time to two hours ahead in UTC, including for host-only
runs. Shutdown scheduling must succeed before optional HTTPS discovery or
backend installation. When enabled, builds use the qualified classic builder
and current exact Ubuntu package pins. The one-shot installer job is
owned by systemd with a 105-minute limit; raw diagnostics remain root-private.
Source travels in hash-checked chunks no larger than 24 KiB encoded, not a large
single Run Command packet. Before retrying, the hook observes the same durable
job. Observation/submission timeouts never repeat initialization. Successful
reruns perform readback/finalization; failed, unknown, differently sourced or
preexisting deployments fail with retained data instead of resets. Deliberate
upgrade/repair is a separate future workflow. Root and nested `.azure` state are
ignored. See [private installer details](../../docs/private-vm-installation.md).

Then, from `experiments/vm`, run the automated guest tests. These upload only
the six explicitly listed original Python files and one synthetic JSON fixture
through Azure Run Command, retaining their repository-relative paths;
source SHA-256 values are checked in the guest. No package installation or
GitHub access from the VM is needed. Python 3 is provided by the Ubuntu image.

```powershell
$group = "rg-azd-santa-vm-$environment"
./Test-VmLab.ps1 -SubscriptionId $subscription -EnvironmentName $environment -Initialize
# Initialize is one-time and fails if receipt.db already exists.
az vm restart --subscription $subscription --resource-group $group --name vm-santa-lab
./Test-VmLab.ps1 -SubscriptionId $subscription -EnvironmentName $environment
# Optional -ReceiptPath writes a private JSON result to an absent path.
```

Compare both guest boot IDs and source hashes, and verify the same VM resource
ID. A same-boot re-read is not reboot evidence. Probe checks exact snapshot rule
bytes, reported revision and revocation fixture state after reopening SQLite.
Missing/corrupt/changed state fails rather than reinitializing it. The separate
durability suite tests process interruption/rollback; neither suite proves
durability across region/storage loss or restoration of an old valid database.

## Cost and stop controls

For a district budgeting for one West US 2 lab, keeping the disk and public IP
for a 730-hour month costs **$6.05** even if the VM stays deallocated. Add
$0.0376 for each hour Azure keeps the VM allocated. [Microsoft's VM billing
guide][vm-billing] explains why a stopped but allocated VM still incurs compute
charges. Deallocating the VM stops those charges.

| Example schedule | Allocated VM hours | Compute | Disk and IP | Monthly estimate (USD) |
| --- | ---: | ---: | ---: | ---: |
| Allocated all month | 730 | $27.45 | $6.05 | **$33.50** |
| 8 hours × 20 school days, deallocated otherwise | 160 | $6.02 | $6.05 | **$12.07** |
| Deallocated all month | 0 | $0.00 | $6.05 | **$6.05** |

Each estimate uses one month of disk storage plus 730 hours of public IP
retention ($2.40 + 730 × $0.005), then adds compute and rounds to cents.
These planning estimates exclude disk transactions, network traffic,
diagnostics, optional backup and monitoring, discounts, credits and taxes.
Recheck rates and available subscription credit before longer runs.

**Retail rates on 2026-12-12** came from the public [Azure Retail Prices
API][retail-api]. Open each meter ID to check the current USD rate without an
account or subscription. The links filter by `armRegionName` (`westus2`),
`priceType` (`Consumption`) and `meterId`. Compare `retailPrice` and
`unitOfMeasure` with the dated rates below.

| Resource | Consumption meter ID | USD retail rate |
| --- | --- | ---: |
| Linux `Standard_B2als_v2` (Virtual Machines Basv2, B2als v2) | [`2fafafd5-3f6b-5418-bbfc-a7356aa0cf10`][vm-rate] | $0.0376 per allocated hour |
| 32 GiB Standard SSD (E4 LRS Disk) | [`1bcf6709-ac44-4e25-bd1f-9573da80dca4`][disk-rate] | $2.40 per month base |
| Standard IPv4 Static Public IP | [`9c150bf9-2bad-430e-a53c-c213804f49ef`][ip-rate] | $0.005 per hour |

Burstable CPU credits are not two dedicated sustained cores. No paid
backup/monitoring service is enabled.

[vm-billing]: https://learn.microsoft.com/en-us/azure/virtual-machines/states-billing
[retail-api]: https://learn.microsoft.com/en-us/rest/api/cost-management/retail-prices/azure-retail-prices
[vm-rate]: https://prices.azure.com/api/retail/prices?currencyCode=USD&%24filter=armRegionName%20eq%20%27westus2%27%20and%20priceType%20eq%20%27Consumption%27%20and%20meterId%20eq%20%272fafafd5-3f6b-5418-bbfc-a7356aa0cf10%27
[disk-rate]: https://prices.azure.com/api/retail/prices?currencyCode=USD&%24filter=armRegionName%20eq%20%27westus2%27%20and%20priceType%20eq%20%27Consumption%27%20and%20meterId%20eq%20%271bcf6709-ac44-4e25-bd1f-9573da80dca4%27
[ip-rate]: https://prices.azure.com/api/retail/prices?currencyCode=USD&%24filter=armRegionName%20eq%20%27westus2%27%20and%20priceType%20eq%20%27Consumption%27%20and%20meterId%20eq%20%279c150bf9-2bad-430e-a53c-c213804f49ef%27

After tests, deallocate this exact VM:

```powershell
az vm deallocate --subscription $subscription --resource-group $group --name vm-santa-lab
```

Run the status command from `experiments/vm` with the explicit nested azd
environment to verify deallocation or inspect an interrupted `azd up`.

```powershell
./Get-SantaPrivateVmStatus.ps1 -EnvironmentName $environment
```

It reads the selected azd values, Azure CLI account selection, resource group,
VM, deployment and one VM instance view. Missing or mismatched deployment outputs produce unknown power and
allocation. Saved evidence describes a prior installation only. A stopped VM
can still be allocated, and retained disks and public IPs may incur charges
after deallocation. See [Azure VM states and billing](https://learn.microsoft.com/en-us/azure/virtual-machines/states-billing).

For a disposable test, save the receipts you need and retire the exact lab group. Group
deletion permanently removes its OS disk, public IP, and synthetic state. Check
that no Intune profile, external integration, or planned recovery uses this lab.

```powershell
./Remove-SantaVmLab.ps1 -TenantId $tenant -SubscriptionId $subscription `
  -EnvironmentName $environment -VmInstanceId $vmInstanceId -WhatIf
```

Use `SANTA_VM_INSTANCE_ID` from the accepted nested `azd` deployment outputs.
Run the same command without `-WhatIf` to confirm retirement. The script checks
the lab identity, resources, locks, and Storage subnet rules visible in the
selected subscription. It waits for Azure to confirm the group is gone. It
requires existing Azure read and group-deletion access. The root Intune project
has a separate lifecycle. Finish other deployments and changes to this group
before retiring it. See [Azure resource group deletion][azure-delete].

[azure-delete]: https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/delete-resource-group

## Remaining gates

The server candidate is pinned Zentral core. General application ingress,
scheduled certificate renewal, supported upgrades, and integrated recovery
remain open. See the [current backend status](../../docs/backend-status.md).
The Container Apps deployment must use equivalent application tests and explicit
durable storage; synthetic host results cannot substitute for that comparison.

Follow-ups: [server qualification #45](https://github.com/nathanmcnulty/azd-santa/issues/45),
[Container Apps comparison #46](https://github.com/nathanmcnulty/azd-santa/issues/46).

## Live receipt, 2026-10-22

- `sub-patriot-lab` was Disabled with spending limit On. `sub-mvp` was Enabled;
  selected subscription `a80941e8-c2b9-4bc9-83ad-117cc40d0bea`, West US 2.
- Separate group `rg-azd-santa-vm-lab-20261022`, VM `vm-santa-lab`.
  Existing `rg-azd-santa-pilot` and the real Mac configuration were unchanged.
- Bicep compiled; subscription validation succeeded with no nested-template
  short-circuit; `azd provision` succeeded. Image exactVersion and Trusted Launch
  settings were read back; NSG readback confirmed priority-100 deny-all inbound.
- Post-deployment inventory also found a system-assigned VM identity and a
  successful `Microsoft.GuestConfiguration/AzurePolicyforLinux` extension, neither
  declared by this template. This appears to be existing subscription-policy
  behavior; the activity log records a separate service principal deploying the
  extension. They were preserved. A direct role-assignment lookup for the VM
  principal returned no entries; this is not a full effective-authority audit.
- First guest execution correctly failed on a missing JSON fixture; the helper
  did not confuse Azure command acceptance with test success. Upload layout was
  corrected to include that fixture at its repository-relative path.
- Subsequent guest runs passed 20 HTTP conformance, 12 durability and 3 probe
  tests **both before and after an actual Azure VM restart**. Private receipts
  bind the same VM ID and source bundle SHA-256
  `c8e859471b7698e96a9321bfff9d1c979d135fbead52f435e2eae588a5f166eb`
  to different guest boot IDs. Exact persistent snapshot and device fixture
  markers survived the reboot. No Mac interoperability is claimed.
- Private JSON receipts and generated SSH key stay under ignored `.azure/vm-lab/`.
  No credentials or real-device payloads were uploaded. State is synthetic only.
- VM was deallocated after the tests; fresh instance-view readback confirmed
  `PowerState/deallocated`. See [Cost and stop controls](#cost-and-stop-controls)
  for the retained disk and public IP estimate.
- Local PowerShell 7.6.6 / Pester 6.2.0 validation passed all 119 tests; the
  canonical permission schema passed. New VM permission evidence hashes are
  checked. Pre-existing baseline
  permission evidence hash drift is tracked separately in
  [#47](https://github.com/nathanmcnulty/azd-santa/issues/47); no claim that every
  historical entry's hash was already current.

References: [Azure explicit outbound](https://learn.microsoft.com/en-us/azure/virtual-network/ip-services/default-outbound-access),
[Basv2 specifications](https://learn.microsoft.com/en-us/azure/virtual-machines/sizes/general-purpose/basv2-series).
