# One Mac credential and delivery sequence

Use one explicit static Intune group containing the authorized Mac in Monitor
mode. Keep the existing owned five-profile receipt and unchanged assignment.
Select the pinned Zentral pilot and the [same source-IP application window](application-window.md)
as the Mac. The operator must complete real local administrator MFA before using
the bound enrollment. Use PowerShell 7.6+ and existing cached Azure, Graph and
Defender permissions. The enrollment command accepts the baseline and the [exact qualified successor](integrated-operator.md).

## Issue, revoke or replace

Fill the explicit named inputs from the selected deployment and Mac. The
Entra device object ID, Entra device ID, Defender machine ID and hardware UUID
are distinct. Use private absolute output paths and retain each resulting
`.intent.json` next to its output.

```powershell
$enrollment = @{
    DeploymentBindingPath = $bindingPath
    Account = $azureAccount
    Serial = $macSerial
    HardwareUuid = $macHardwareUuid
    OperatorUsername = $operator
    OperatorEmail = $operatorEmail
}
./experiments/server/Invoke-SantaPilotEnrollment.ps1 @enrollment -PrivateOutputPath $initialProfile
$issued = ./experiments/server/Invoke-SantaPilotEnrollment.ps1 @enrollment -Action Create `
  -PrivateOutputPath $initialProfile -ReadbackOnUnknown
```

The first invocation is a local plan. After completing initial delivery and
observing native sync, explicitly revoke the exact active attempt. Review the
backend's credential rejection separately from its revocation receipt.
After the revoke response and while the old profile is still installed,
have the approved Mac operator trigger or observe its next sync. Record the
selected endpoint's HTTP 403 on that old credential privately before applying
the replacement. Keep the stage observations distinct if the Mac is offline.

```powershell
$revoked = ./experiments/server/Invoke-SantaPilotEnrollment.ps1 @enrollment -Action Revoke `
  -PriorIntentPath $issued.intentPath -PrivateOutputPath $revokedReceipt -ReadbackOnUnknown
$replacement = ./experiments/server/Invoke-SantaPilotEnrollment.ps1 @enrollment -Action Reissue `
  -PriorIntentPath $revoked.intentPath -PrivateOutputPath $replacementProfile -ReadbackOnUnknown
```

Revoke and Reissue act on the same exact configuration, enrollment and
credential row. Reissue requires the verified revoked predecessor and
generates a new bearer. The existing Mac binding, quota, rule state and
configuration are preserved. Keep the old profile private until old authority
rejection is verified. Use the replacement intent for any later revoke.
There is deliberate credential downtime between revoke and device delivery.

A lost response may be observed in the same invocation with the same
recipient. An uncertain attempt that outlives the process needs private
backend reconciliation. Preserve it and never submit another successor to
the same intent. A private journal entry alone is insufficient evidence of
either revocation or successful reissue.
[Enrollment transport](pilot-enrollment-transport.md)

## Review and deliver the owned profile

Choose the initial or replacement private export as `$privateProfile`.
Previously reviewed source evidence should bind the exact pinned provider
and client. The helper computes the current profile and evidence digests and
the credential fingerprint. Record the fingerprint privately for the
independent Mac readback.

```powershell
$review = ./scripts/New-SantaPilotProfileQualification.ps1 -ProviderProfilePath $privateProfile `
  -ReviewEvidencePath $sourceReview -QualificationPath $qualification -DeploymentBindingPath $bindingPath
$material = @{
    ProviderProfilePath = $privateProfile
    QualificationPath = $review.qualificationPath
    ReviewEvidencePath = $sourceReview
    ExpectedSyncOrigin = $origin
    DeploymentBindingPath = $bindingPath
}
$preview = ./scripts/Invoke-SantaIntuneSyncProfile.ps1 @target @material -Action Preview
$applied = ./scripts/Invoke-SantaIntuneSyncProfile.ps1 @target @material -Action Apply `
  -ExpectedCurrentProfileSha256 $preview.currentProfileSha256 `
  -ExpectedProposedProfileSha256 $preview.proposedProfileSha256 -CheckpointPath $applyIntent
```

Use the `$target` selector in the [VM runbook](vm-pilot.md). Preview reads
the exact configuration and the one-device target and returns the proposed
digest. Apply uses the same merge and checks the reviewed digest and current
state before one PATCH. It verifies the readback. An uncertain PATCH needs
`-Action Observe -CheckpointPath $applyIntent` with the same target before
any new write.

## Verify and remove the Mac settings

Separately authorize publishing the exact reviewed diagnostic to the existing
Defender library through `Publish-SantaLiveResponseScript.ps1 -ScriptPath
./scripts/live-response/Get-SantaProfileState.sh`. Use the existing
Defender endpoint context. Require the exact library digest, Defender machine
ID and matching Entra device ID. Use a fresh result path per check.
[Defender machine identity field](https://learn.microsoft.com/en-us/defender-endpoint/api/get-machine-by-id)

```powershell
$deviceCheck = @{
    MachineId = $mdeMachineId
    ExpectedMachineName = $mdeMachineName
    ExpectedTenantId = $tenant
    ExpectedAccount = $mdeAccount
    ScriptName = 'Get-SantaProfileState.sh'
    ExpectedEntraDeviceId = $entraDeviceId
}
./scripts/Invoke-SantaLiveResponseHealth.ps1 @deviceCheck -ExpectedManagedSyncState Present `
  -CapturedAfterUtc $applied.verifiedAtUtc -ExpectedSyncOrigin $origin `
  -ExpectedCredentialFingerprint $review.credentialFingerprint -ResultPath $deliveryResult -Apply
```

Treat the matched managed profile fingerprint, successful native sync, and
backend old-credential rejection as distinct receipts. Use a controlled
sync with the authorized Mac and the window open to prove native sync.
A replacement fingerprint on the same Mac by itself proves only the
observed installed preference. A missing or unreadable managed plist yields
unknown. Profile inventory, Graph readback and Defender action acceptance
do not establish that the native diagnostic produced the expected state.

Undo any separately approved test rule and verify its native withdrawal while
the Mac still syncs. Revoke the final active credential using its exact intent,
then remove the two settings from the existing owned profile.

```powershell
$before = ./scripts/Invoke-SantaIntuneSyncProfile.ps1 @target -Action Inspect
$removed = ./scripts/Invoke-SantaIntuneSyncProfile.ps1 @target -Action Remove `
  -ExpectedCurrentProfileSha256 $before.currentProfileSha256 -CheckpointPath $removeIntent
./scripts/Invoke-SantaLiveResponseHealth.ps1 @deviceCheck -ExpectedManagedSyncState Absent `
  -CapturedAfterUtc $removed.verifiedAtUtc -ResultPath $removalResult -Apply
```

Use the verified Observe timestamp after a reconciled write. If Remove reports
both settings already absent in Graph, use a fresh cutoff after that read.
Confirm native Monitor and rule state, close the application window and verify
the original deny-all NSG and TCP443 unbound.

The offline lifecycle exercises the pinned sync guard against the revoked
bearer and its replacement. The actual pilot HTTP rejection, successful
replacement sync, Defender managed readback and final removal require the
approved VM and Mac. No live attempt was made in this implementation.
