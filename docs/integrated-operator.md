# Optional one-Mac VM cutover

Use this sequence on the selected private Trusted Launch VM and its existing
one-device static Intune group. Keep Santa in Monitor. Use PowerShell 7.6.6,
the existing owning Azure, Graph and Defender sessions, separate private paths
for all receipts and profiles, and the same approved public IPv4 for the
operator and Mac. The default compute-free deployment still uses the existing
profiles and baseline pin.

1. Download the [qualified successor archive](https://github.com/nathanmcnulty/azd-santa/actions/runs/46204191960/artifacts/15287396079)
   while retained. Verify the archive SHA-256 and image ID in the
   [pair lock](../experiments/zentral-forward/pair.lock.json), retain a
   private copy, and use its `target-server` and `migrations.json` in the
   [revision operator's Prepare command](vm-revision-maintenance.md#one-operator-entry-point).
   Run from this checkout. Use the original deployment's `--original-lock`
   and the exact completed, independently authenticated backup. Capture the
   original with ingress closed and retain its disk and rollback journal.
   Review `realms.0016_realmuser_scim_updated_at` against the captured schema.
   Stage the exact archived image on the candidate. Run the closed-ingress
   disk and guest Plan/Apply/Observe sequence and record ARM attachment,
   actual guest boot, migration and runtime admission separately.
2. After guest admission, use the successful guest observation to make a
   fresh local binding. Preserve the previous binding and intent history. Run
   from this checkout with the original Azure deployment ID and two new
   owner-private paths in the same selected environment directory.

   ```powershell
   Import-Module ./experiments/server/SetupTransport.psm1 -Force
   $outputs = Get-Content -LiteralPath $originalBindingPath -Raw | ConvertFrom-Json -AsHashtable
   if (-not $guestObservation.guest_verified -or $guestObservation.state -cne 'candidate-loopback-ready') {
       throw 'Verify the selected candidate with guest-observe before creating its binding.'
   }
   $outputs.ComposePath = $guestObservation.receipt.compose_path
   $outputs.ComposeSha256 = $guestObservation.receipt.compose_sha256
   $outputs.ImageId = $guestObservation.receipt.image_id
   Complete-SantaBackendInstallation -InstallationOutputs $outputs -DeploymentId $deploymentId `
     -InstallationReceiptPath $candidateInstallReceipt -OperatorBindingPath $candidateBindingPath
   ```

3. [Open the bounded HTTPS window](application-window.md) and wait for the
   trusted-login check. In a browser on the approved IP, the administrator
   signs in with the existing local password and MFA factor and verifies the
   expected account. A first-time install requires the [sealed bootstrap
   flow](operator-recovery.md#setup-and-recovery-from-the-azd-environment),
   password setup, TOTP enrollment and a fresh password-plus-TOTP sign-in.
   Use recovery only for a separately verified lost-factor case.
4. In the [one-Mac sequence](one-mac-authority.md), set `$bindingPath` to
   the candidate binding for enrollment and profile review. Use the exact
   prior verified `.intent.json` from the baseline for the first Revoke or
   Reissue on the candidate. In the revoke-before-cutover case, have the Mac
   attempt sync with its previous profile and verify the server's HTTP 403
   before and after Reissue. If revoking after cutover, first verify the active
   credential still syncs, then revoke and verify the old profile's 403.
   Review Intune Preview and confirm the proposed digest before Apply. If
   Apply is uncertain, Observe the existing intent. The Mac operator checks
   in with Intune and triggers or observes Santa sync. Collect a fresh
   Defender readback of the managed replacement credential fingerprint and
   a separate successful native Monitor sync receipt. The production
   profile and credentials remain private.
5. Revert any approved test rule, verify withdrawal, revoke the last
   credential and use guarded Intune Remove. The Mac operator checks in
   again and obtains an independent managed-settings absence receipt.
   Close the window and verify the unbound listener and original deny-all
   NSG. If interrupted, run Close against the same attempt directory until
   its terminal receipt; resolve an unknown opening before any new window.
   Deallocate when done. For a failed candidate, retain evidence and follow
   [original-disk resume and exact disk cleanup](vm-revision-maintenance.md#induced-failure-original-resume-and-cleanup).
   A rollback can bring back a revoked bearer or administrator access. Keep
   ingress at deny-all and the public listener stopped until the operator
   passes the [authority reconciliation gate](vm-revision-maintenance.md#reconcile-authority-before-reopening).
   Reconcile every affected enrollment and administrator revocation since capture,
   replace uncertain credentials, and verify old bearer rejection in isolation.
   Keep activation blocked if any of these checks remains unresolved.

## Evidence for this revision

The pinned upstream Santa subtree is identical across this pair. The
source-reviewed settings are `ClientMode = 1`, the selected HTTPS origin
with `/public/santa/sync/`, and the `Zentral-Authorization: Bearer …` header.
The reviewed enrollment binds one normalized hardware UUID and serial with
quota one. The maintained overlay checks for revocation and expiry before
every Santa sync stage. Use this section as `$sourceReview` by passing this
document's path to the profile qualification helper.
[Target profile generator](https://github.com/zentralopensource/zentral/blob/c6339b39dad38f4948c74f86c6174e0c330e2958/zentral/contrib/santa/utils.py#L15-L26) ·
[Target sync dispatch](https://github.com/zentralopensource/zentral/blob/c6339b39dad38f4948c74f86c6174e0c330e2958/zentral/contrib/santa/public_views.py) ·
[Reviewed source comparison](../experiments/zentral-forward/prepare.py)

The exact-image CI rehearsal uses a disposable Linux Docker fixture. Its
credential check issues and revokes through the maintained Django worker on
the baseline, runs the real migration, reissues on the same enrollment on the
successor, and checks the old credential's rejection and replacement Monitor
sync over loopback. Read its published qualification receipt for the result.
That forward rehearsal does not reconcile authority restored by a disk rollback.
Browser MFA, trusted TLS on the owned VM, a real Trusted Launch swap and
rollback, Intune delivery, Defender readback and native Mac sync after that
swap still require the live operator. The historical snapshot has its own
evidence and cannot supply those receipts.
