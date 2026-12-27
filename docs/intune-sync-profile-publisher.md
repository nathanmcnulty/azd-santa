# Publishing the owned Santa sync profile

`scripts/Invoke-SantaIntuneSyncProfile.ps1` defaults to `-Action Disabled` and
makes no requests. Other actions use an existing delegated Graph session without
sign-in or consent prompts. `Inspect` and `Observe` leave request settings unchanged.
For `Apply` and `Restore`, use a fresh, dedicated PowerShell 7.6 process. Run
`Set-MgRequestContext -MaxRetry 0 -ClientTimeout 30` immediately after the approved
`Connect-MgGraph` sign-in, before any Graph request, including `/me`.
Microsoft.Graph.Authentication 2.41.2 reset settings at sign-in, and changing
them after the first request broke authentication. The publisher verifies both
settings before writing and restores them only if it changed them.

Supply the exact expected tenant/account, static pilot group ID/name, Entra device
**object ID and deviceId**/name, existing configuration object ID, and original
five-profile ownership receipt. Inspection verifies complete unpaginated membership,
exactly one Mac, the device identity, one owned configuration, and its sole unchanged
group assignment. It returns a current payload SHA-256 for review. It does not
retrieve or report endpoint health.

## Prepare the Zentral qualification offline

**One-Mac lab only.** After reviewing the Zentral source at the commit in
`experiments/server/zentral-source.lock.json` against the pinned Santa client,
save your actual review notes as a separate, nonempty UTF-8 file. Keep the
notes, exported profile and receipt in a private local directory outside Git.

Run from the repository root. Set `$privateDir` to the private directory’s absolute
path. Reuse the ownership receipt and target values supplied to `Inspect`.
`$tenantId` is the tenant ID, `$groupId` the pilot group ID and `$configurationId`
the owned configuration profile’s object ID. Replace the example origin with
the independently confirmed HTTPS origin without a trailing slash.

```powershell
./scripts/Get-SantaProviderProfilePlan.ps1 -EnablePlanning -PrepareZentralReview `
  -ExpectedSyncOrigin 'https://zentral.example.invalid' `
  -ProviderProfilePath "$privateDir/export.mobileconfig" `
  -ReviewEvidencePath "$privateDir/review.txt" -OwnedReceiptPath "$privateDir/receipt.json" `
  -ExpectedTenantId $tenantId -ExpectedGroupId $groupId `
  -ExpectedConfigurationObjectId $configurationId `
  -QualificationPath "$privateDir/qualification.json"
```

The planner creates a new qualification once, binding the export, generated
Monitor baseline and notes by hash. `zentral-enrollment` is a fixed nonsecret
label. The planner hashes the notes without checking their contents against
the Santa and Zentral pins. This provides no proof of Mac behavior.
Preparation makes no requests, grants no consent and leaves sync disabled.

## Apply and restore

For explicit `-Action Apply`, also supply `-ExpectedCurrentProfileSha256`,
`-ExpectedSyncOrigin`, `-ProviderProfilePath`, `-QualificationPath`,
`-ReviewEvidencePath`, and a fresh absolute `-CheckpointPath` in an existing local
directory. The provider plan qualification must bind the exact reviewed profile
bytes, current client/baseline, pinned Zentral revision and offline source review.
Synthetic fixtures are rejected. The expected origin is an HTTPS origin without
userinfo, path, query or fragment; the only accepted sync path is
`/public/santa/sync/`, with one `Zentral-Authorization: Bearer ...` enrollment header.
Provider inputs contain a credential: retain them only in an operator-controlled
private directory, avoid transcripts/debuggers and delete them through your normal
secret-handling process when no longer needed. Do not paste them in issues or logs.
The public offline plan remains digest-only and `publicationAllowed=false`.
Explicit Apply is a separate operator action, not authorization inferred from a plan.

The command preserves the current owned profile's organization, identifiers and
UUIDs, requires every baseline setting (including Monitor mode and StaticRules),
and merges only the two sync settings. It reads the full scope again, writes an
exclusive nonsecret intent checkpoint, and submits one PATCH to that configuration
object containing the fixed macOSCustomConfiguration type plus only payload and
payloadName. It never creates profiles, posts
assignments, changes the other four profiles, or changes the device mode. The three
required cached scopes are DeviceManagementConfiguration.ReadWrite.All,
Group.Read.All and Device.Read.All; metadata is not permission to grant them.

A fresh payload and complete assignment readback must match before success is
reported. Concurrent tenant changes remain possible between read and PATCH;
If-Match is supplied only when Graph returns an ETag, and this command does not
claim transactional assignment/membership protection. Limit unrelated tenant edits
during this one-device operation. SDK timeout bounds each request, not the entire
workflow or server-side execution.

Any uncertain PATCH result preserves the checkpoint and does not retry. Keep the
same selected target and receipt, and use `-Action Observe -CheckpointPath ...` to
read the exact object. Observe reports desired, previous or drifted payload with
no mutation. Reusing the same intent path for Apply fails. A new path is not a
safe way to retry an ambiguous operation: resolve Observe/drift and review first.
Keep the checkpoint and its sibling files together in a private directory
(restrict the directory ACL on Windows). Before the first PATCH from an unsynced
baseline, Apply saves the exact original bytes as `<CheckpointPath>.original.mobileconfig`.
Rotation saves no profile and cannot restore a previous credential.

To undo that first Apply, use `-Action Restore -CheckpointPath ...` with the same
target and ownership receipt. No provider files, origin or current hash are needed.
Restore requires the exact applied hash and unchanged scope. It verifies that the
saved Monitor profile matches the live profile with only `SyncBaseURL` and
`SyncExtraHeaders` removed. It records one attempt in `<CheckpointPath>.restore.json`.
After uncertainty, run Observe with the original Apply checkpoint to check that
attempt without replaying it.

Local privileged tampering with inputs/checkpoints is outside this boundary.

The ordinary baseline publisher now rejects updating an active sync payload unless
both `-AllowProfileUpdate` and the distinct `-AllowSyncRemoval` are explicit.
Removing the sync settings from a profile does **not** establish that previously
downloaded rules were cleared. Native macOS profile delivery, Santa sync/rule receipt,
execution and rollback behavior remain separate unproven gates. Offline mocked
publisher tests are not Intune acceptance or native qualification.

Failure codes include the stage and PATCH status. For example,
`SantaSync.CachedIdentity.NoPatchSubmitted` directs you to verify the cached
account and scopes. `PatchMayHaveStarted` directs you to Observe using the
existing checkpoint. `PatchVerified` means payload and scope readback matched
before a local receipt or SDK session cleanup failed.
