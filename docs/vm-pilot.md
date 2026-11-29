# Optional one-Mac Azure VM pilot

The default deployment is [Intune-only Monitor](deployment.md) and uses no Azure
compute. Use this runbook for a separately approved centralized Santa pilot with
one static Intune group containing exactly one Mac. The nested VM deployment is
a qualification path. Keep Monitor mode, avoid publishing rules in this workflow,
and keep the VM closed outside an approved pilot window.

Use PowerShell 7.6+ from a reviewed checkout. Generate the offline plan with
`./scripts/New-DeploymentPlan.ps1 -Organization Contoso`. Validate with
`./scripts/Test-SantaTemplate.ps1` and `Invoke-Pester ./tests -CI` after importing
Pester 6.2+. Start with the existing owned Intune configuration and its original
five-profile receipt. Keep target IDs, output profiles, receipts, keys and
passphrases in private operator custody. Use existing Azure CLI/azd authorization
and an already authenticated delegated Graph session. Keep the Graph session
dedicated to this operation.

## 1. Install and verify TLS

From `experiments/vm`, select a fresh environment and the intended enabled
subscription. Check each command's exit code before continuing.

```powershell
az account show --subscription $subscription
azd env new $environment --subscription $subscription --location westus2 --no-prompt
azd env set SANTA_PRIVATE_BACKEND_INSTALL true --no-prompt
azd env set SANTA_PRIVATE_HTTPS_ORIGIN true --no-prompt
azd up --no-prompt
./Get-SantaHeldHttpsReadiness.ps1 -EnvironmentName $environment
./Invoke-SantaHeldCertificateTrial.ps1 -EnvironmentName $environment -WhatIf
```

The installer stages the pinned stack and writes the operator binding path to
`SANTA_OPERATOR_BINDING_PATH`. Retain it privately. Unchanged-source reruns
observe and finalize the same installation. A failed or unknown install requires
reconciliation on the same target. Use the [VM lab reference](../experiments/vm/README.md)
for install details and the automatic shutdown schedule.

In an approved certificate window, run the trial without `-WhatIf`. Verify the
trusted held HTTP 503 response, stopped listener and restored deny-all NSG.
If interrupted, reconcile the same saved ingress intent before retrying or
leaving the VM. The trial serves a certificate-only listener. Scheduled Azure
renewal and full application ingress remain unqualified. A bounded renewal trial
supports `-Mode Renew`. [TLS trial and reconciliation](https-edge.md#held-certificate-qualification)

## 2. Bootstrap administrator MFA

Proceed only when a separately qualified, source-IP-restricted application window
is available for this exact VM. The repository still needs a maintained
application-window command that binds the installed runtime and hostname,
starts the deadline-bound proxy with the existing admission guards, and
reconciles both listener and NSG closure. The held TLS trial does not open the
application.

From `experiments/vm`, preview and then explicitly run the setup command.

```powershell
./Invoke-PrivateBackendOperatorSetup.ps1 -EnvironmentName $environment -Mode bootstrap `
  -Username $operator -Email $operatorEmail -Reason 'Initial pilot administrator' -WhatIf
```

Remove `-WhatIf` after review. Complete password and TOTP enrollment in the
local browser and verify a human MFA sign-in. Preserve the attempt if the outcome
is uncertain. Use the [operator recovery procedure](operator-recovery.md) for
lost factors. A previous restricted HTTPS pilot proved human enrollment and
sign-in. Entra Easy Auth remains deferred. [Issue #108](https://github.com/nathanmcnulty/azd-santa/issues/108)

## 3. Preview and apply one Mac's sync settings

Use the [one-Mac credential and delivery sequence](one-mac-authority.md) for
issuance, rotation and the independent Defender evidence. The selector below
is shared by Preview, Apply, Observe and Remove.

From the repository root, use [the enrollment command](pilot-enrollment-transport.md)
with its default Plan action. Supply the private deployment binding, cached Azure
account, administrator username/email, exact Mac serial and hardware UUID, and
an absent private output path. Explicit Create produces the credential-bearing
profile.

```powershell
$enrollment = @{
    DeploymentBindingPath = $bindingPath
    Account               = $azureAccount
    Serial                = $macSerial
    HardwareUuid          = $macHardwareUuid
    OperatorUsername      = $operator
    OperatorEmail         = $operatorEmail
    PrivateOutputPath     = $privateProfile
}
./experiments/server/Invoke-SantaPilotEnrollment.ps1 @enrollment
# After approving the plan and confirming human MFA on this runtime:
./experiments/server/Invoke-SantaPilotEnrollment.ps1 @enrollment -Action Create -ReadbackOnUnknown
```

Reconcile any unknown attempt before another Create. Prepare and review the
exact provider material using the [offline plan](provider-profile-planning.md).
Use the maintained qualification generator in that sequence to bind the
private export and the operator-supplied source review. The current export-to-Intune sequence requires live
qualification on the selected VM and Mac.

In PowerShell, keep the exact selector together for all four Intune actions.

```powershell
$target = @{
    ExpectedTenantId              = $tenant
    ExpectedAccount               = $graphAccount
    ExpectedGroupId               = $pilotGroup
    ExpectedGroupDisplayName      = $pilotGroupName
    ExpectedDeviceObjectId        = $entraDeviceObject
    ExpectedDeviceId              = $entraDeviceId
    ExpectedDeviceName            = $macName
    ExpectedConfigurationObjectId = $configuration
    OwnedReceiptPath              = $ownershipReceipt
}
$before = ./scripts/Invoke-SantaIntuneSyncProfile.ps1 @target -Action Inspect
```

Inspect previews the current payload digest and validates the existing profile,
assignment and sole group member. After reviewing the offline plan and digest,
the explicitly approved write is:

```powershell
./scripts/Invoke-SantaIntuneSyncProfile.ps1 @target -Action Apply `
  -ExpectedCurrentProfileSha256 $before.currentProfileSha256 -ExpectedSyncOrigin $origin `
  -ProviderProfilePath $privateProfile -QualificationPath $qualification `
  -ReviewEvidencePath $sourceReview -CheckpointPath $applyIntent
```

Use a fresh absolute checkpoint path for a new reviewed operation. If PATCH
may have started, use `-Action Observe -CheckpointPath $applyIntent` with the
same selector. Observe reads back that operation without replay. Confirm
effective Monitor mode and sync on the selected Mac independently of Graph
readback. The retired pilot proved policy receipt, controlled execution and a
blocked-event counter. Full event indexing, retention and credential rotation
remain open. [Publisher contract](intune-sync-profile-publisher.md) ·
[Native pilot evidence](native-pilot-delivery-qualification.md)

## 4. Remove sync and close the window

Confirm that any separately approved test rules have been withdrawn and their
removal verified while the Mac can still sync. Run Inspect again and review the
current digest before the explicit removal.

```powershell
$before = ./scripts/Invoke-SantaIntuneSyncProfile.ps1 @target -Action Inspect
./scripts/Invoke-SantaIntuneSyncProfile.ps1 @target -Action Remove `
  -ExpectedCurrentProfileSha256 $before.currentProfileSha256 -CheckpointPath $removeIntent
```

Remove strips only `SyncBaseURL` and `SyncExtraHeaders` from the owned Monitor
configuration. Use Observe with the removal checkpoint on uncertainty. On the
Mac, confirm Monitor mode, both keys absent and the observed rule state. Revoke
the pilot enrollment through the separately approved backend procedure. Stop the
listener and verify deny-all ingress. Deallocate the selected VM and verify power
state. The previous pilot proved native profile removal through a separate
retirement procedure. This Remove command has offline fixture evidence.

## 5. Backup, upgrade and rollback

Before maintenance, close ingress and retain the exact VM/runtime identifiers,
source and image digests. Establish an independent private backup with the exact
images, authenticated encrypted application archive and separately held encrypted
recipient and passphrase. Require a completion readback before relying on a
capture. [Cold capture](cold-backup.md) · [Off-host retention and key export](offhost-ciphertext-retention.md)

The historical application archive passed isolated dependency restore and later
portable-key authentication on the original workstation. The separate retired
HTTPS pilot snapshot passed managed-disk recreation. Recovery of that snapshot
still needs a closed-ingress VM boot, database and enrollment checks, and
current-authority reissue before any activation. Keep the independent encrypted
key copy and a portable-key drill on a different host as open checks.

Stop at the maintenance decision point. The [host-helper update](private-helper-upgrade.md)
has explicit Plan, Apply and Observe stages for the helper alone. A backend
revision upgrade needs a maintained command that attests the installed generation,
authenticates and rehearses its backup, stages the pinned replacement and checks
migration and health while ingress is closed. Rollback needs a separately
verified restore of the prior generation and data, including migration reversal
by restoring the pre-upgrade state, followed by TLS, MFA and one-Mac Monitor
checks before reopening. The historical archive and disk recreation do not
satisfy those gates. The next milestone also needs a maintained capture,
off-host verification and isolated restore entry point for the selected
generation, plus bounded enrollment revocation/reissue with Mac readback.

## Equivalent monthly cost worksheet

Use the pinned November 2026 West US 2 retail comparison, USD per 730-hour
month, with no free allowances. Compare one running instance, the same pinned
workload, six persistent volumes, equal retained data and backup copies, the
same traffic and egress, log retention and recovery objectives. The seven
co-located Container Apps services are a sizing scenario. The NFS trial covered
one PostgreSQL share. [Pinned cost and trial evidence](https://github.com/nathanmcnulty/azd-santa/blob/45f0bace97dd015bd7470d526dfab0253831a5e2/docs/hosting-cost-comparison.md)

| Monthly line | One B2als v2 VM | Container Apps, co-located replica |
| --- | ---: | ---: |
| Active / allocated idle / one-third active compute | $27.45 / $27.45 / $27.45 | $193.16 / $55.19 / $101.18 |
| Persistent storage and service ingress | $2.40 disk + $3.65 IPv4 | $16 × number of tested-size NFS shares + ingress/network charges |
| Compute off | $6.05 disk and IPv4 subtotal after deallocation | $16 × shares plus fixed network charges at scale to zero |
| Backup | Snapshot billed GiB × rate + encrypted archive and image storage, operations and restore egress | Share snapshots or equivalent consistent backups + the same archive, image, operations and restore lines |
| Operations | Monthly hours × labor rate for TLS, patching, backup, drills and on-call | Monthly hours × same labor rate for platform/storage changes, backup, drills and on-call |

Add common egress, logging, storage transactions, optional registry, temporary
restore resources and taxes. Sum the chosen compute line with all recurring and
labor lines. Use actual retained GiB, measured duty cycle and recorded operator
hours to complete both totals. The running VM subtotal is $33.50 before those
additions. Deallocation and scale-to-zero remove service availability and should
only be compared on the same offline schedule. Container Apps remains an
experiment pending full-stack persistence and recovery equivalence.
