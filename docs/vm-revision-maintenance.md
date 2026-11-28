# Selected VM backup and revision maintenance

This path is for the optional private Azure VM with a single 32 GiB Standard
SSD OS disk, Trusted Launch and no data disks. Keep the original VM resource
and instance, network, OS disk and original application generation. Maintain the
one-Mac Monitor boundary and deny-all ingress during maintenance.

The operator command plans and submits the OS-disk change. The guest adapter
stages the new runtime on the candidate disk and admits it after the reviewed
forward migration and runtime checks. This path supports the existing project,
volume, configuration and database-role layout. It requires a reviewed
compatible build and preserves the original application data on its disk.
Application downgrades, dependency changes, migration squashes and new
configuration layouts require a separate procedure.

## Capture and retain

Close the pilot window and recheck the selected VM, listener and deny-all NSG.
Use the installed, manifest-bound controller through existing privileged guest
access. Use a fresh destination under a root-controlled parent and use the
public DER of the independently held recovery recipient.

```bash
/usr/bin/python3 -I "$controller" backup --manifest "$manifest" --sha256 "$manifest_sha" \
  --vm-id "$vm_id" --vm-instance-id "$vm_instance" \
  --recipient-public-der "$recipient_public_der" --destination "$destination"
```

Collect the original bytes of `backup-request.json`, that operation's
`maintenance-complete.json` and the capture's `complete.json`. Check the exact
selected generation and completed stop. Timeout or failure requires observing the
same request and operation directory. Preserve partial output and the selected
images. Use the [capture evidence](private-native-capture-qualification.md) and
the [off-host transfer and independent readback commands](offhost-ciphertext-retention.md)
to retain the encrypted capture and its five pinned images.

On the independent private Linux recovery host, run the maintained verifier
with the encrypted portable key, the separately held passphrase and receipt
digests. Save the JSON stdout privately for the maintenance planner.

```bash
python3 experiments/server/verify_retained_backup.py \
  --backup "$retained_ciphertext" --backup-sha256 "$ciphertext_sha" \
  --portable-key "$portable_key" --portable-key-sha256 "$key_sha" > "$authentication"
```

Authentication proves possession of the selected sealed archive and recipient.
Isolated dependency restore, backup image import and current-authority recovery
are distinct checks. If maintenance is abandoned before a disk change, the
original guest can use the installed `backup-resume --manifest ... --sha256 ...`
from the same controller. It checks completion and the original generation
before starting the unit. Observe uncertainties without submitting another start.

## Preserve the original and prepare candidate inputs

After successful cold capture, disable the stopped original service before
snapshotting. Keep its exact unit file and retain the unarmed backup completion
and local ciphertext. Install the reviewed guest adapter under
`/var/lib/azd-santa-qualification` as root before snapshotting so it is available
on either disk. Do this through existing trusted guest access.

```bash
systemctl disable azd-santa-runtime.service
systemctl show azd-santa-runtime.service -p ActiveState -p SubState -p UnitFileState
```

Require inactive, dead and disabled. Deallocate the selected VM, set the OS
disk deletion option to **Detach**, and verify both settings. Copy the cold
original disk to a private incremental snapshot in the independent backup
group with export and public access denied. Create a compatible candidate OS
disk from that snapshot. Keep the original disk detached and preserved after
the change. Both disks must be Linux Gen2 Trusted Launch, 32 GiB Standard SSD,
with platform-managed encryption and no Azure Disk Encryption.
[Azure CLI disk swap and requirements](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/os-disk-swap) · [Trusted Launch boot and VM guest state](https://learn.microsoft.com/en-us/azure/virtual-machines/trusted-launch-faq)

On the workstation, package the reviewed **target revision** and retain the
returned `candidate_revision` digest.

```bash
python3 experiments/server/vm_candidate_runtime.py pack \
  --source "$reviewed_checkout/experiments/server" --output "$candidate_bundle"
```

Use a locally built or independently retained immutable target app image
`sha256:…` from the same reviewed source and core build. Load it on the candidate
disk after boot, using the [exact retained image import](offhost-ciphertext-retention.md).
The guest verifies its ID, upstream revision, core label, role-separated
entrypoint, admission and worker overlays against the bundle. The adapter
does not build the image or modify the four dependency images.

Review the forward migration list on an isolated restore of the same captured
schema with the same target image. Pin SHA-256 over UTF-8 compact JSON of the
ordered `[[app_label,migration_name],…]` list such as `[]` for a schema-neutral
image revision. Review the migrations themselves as code. A matching plan
does not establish data-preservation semantics.

## Plan, apply and observe the disk change

Use a private operator directory. Keep the following values in an evidence
file using original ARM GET response shapes and independently reviewed pins.

| Evidence key | Source |
| --- | --- |
| `facts` | [Maintained ARM endpoint selector](azure-https-endpoint.md) |
| `vm`, `original`, `candidate`, `snapshot` | Exact ARM GETs for VM, disks and snapshot |
| `nsg`, `nic`, `subnet` | Exact ARM GETs for the network resources in the VM's owned group |
| `power_state` | VM instance-view status `PowerState/deallocated` |

The pins file contains `expected_account` (cached Azure operator UPN),
`vm_instance_id`, `original_disk` and `candidate_disk`
(each with `id` and `unique_id`), `snapshot_id`, `snapshot_unique_id`,
`original_manifest_sha256`, `original_generation_sha256`, `ciphertext_sha256`,
`original_revision` and `candidate_revision`. The last two are the original
reviewed source-bundle SHA-256 and the SHA-256 returned by candidate `pack`.
The upgrade attaches the unmodified clone. It can be reversed even when there
is no successful candidate receipt.

On the workstation, capture the plan, review its digest, and explicitly apply.

```bash
swap=(python3 experiments/server/vm_revision_maintenance.py)
inputs=(--evidence "$evidence" --pins "$pins" --request "$request"
  --completion "$completion" --capture "$capture" --authentication "$authentication")
"${swap[@]}" upgrade "${inputs[@]}" --live-read
"${swap[@]}" upgrade "${inputs[@]}" --apply-plan-sha256 "$disk_plan_sha" \
  --intent-path "$private_dir/$vm_instance-upgrade.json"
"${swap[@]}" observe "${inputs[@]}" --live-read \
  --intent-path "$private_dir/$vm_instance-upgrade.json"
```

The default plan uses local evidence. `--live-read` performs readback through
the cached Azure user context. Apply rechecks the same VM, compatible disks,
snapshot lineage, exact closed network and power status before recording
exclusive intent and calling `az vm update --resource-group ... --name ...
--os-disk <resource-id>`. A lost result requires Observe, with the same intent
and no replay. An observation of the prior disk does not exclude a delayed
write. Azure CLI does not expose a conditional disk swap through this command.
Exclude concurrent operators and automation until the operation settles. The
attached disk must report `Reserved` on the deallocated VM and the other disk
`Unattached`. [Azure disk states](https://learn.microsoft.com/en-us/rest/api/compute/disks/update?view=rest-compute-2025-04-01#diskstate)

After a confirmed attachment, explicitly start the selected VM and verify
closed ingress again. The guest verifies its VM/instance and boot disk using
IMDS before stage, apply and readback. ARM attachment alone does not prove a
guest boot or revision. [Azure IMDS storage profile](https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service?tabs=linux)

## Stage and admit the new generation

Transfer the packed bundle into a root-controlled absolute directory under
`/var/lib/azd-santa-qualification` on the candidate boot. Load the reviewed image
locally. Preserve the private selection as mode 0600 under that same root.

| Selection keys | Value |
| --- | --- |
| `scope` | `azd-santa-vm-candidate-selection-v1` |
| `vm_id`, `vm_instance_id` | Exact selected ARM VM resource ID and instance GUID |
| `original_disk_id`, `candidate_disk_id`, `candidate_disk`, `snapshot_unique_id` | The reviewed disk and snapshot pins |
| `original_controller`, `original_manifest` | Exact installed controller and manifest paths on the original |
| `original_controller_sha256`, `original_manifest_sha256`, `original_generation_sha256`, `backup_request_sha256` | Evidence hashes from the stopped original generation |
| `candidate_bundle`, `candidate_revision`, `image_id` | Installed bundle directory, manifest digest and target image ID |
| `migration_env_sha256`, `migration_plan_sha256` | Original root-private `migration.env` hash and independently reviewed plan hash |

Run the following as root on the selected guest through existing private
access. Use the same reviewed adapter bytes and selection for all steps.

```bash
/usr/bin/python3 -I "$adapter" plan --selection "$selection"
/usr/bin/python3 -I "$adapter" apply --selection "$selection" --plan-sha256 "$guest_plan_sha"
/usr/bin/python3 -I "$adapter" observe --selection "$selection" --plan-sha256 "$guest_plan_sha"
```

Candidate Apply checks the unarmed completed capture and stops if retained
container or disk identity has changed. It copies the verified configuration,
starts the existing dependency containers, creates three stopped replacement app
containers and runs one migration job as the original database owner. It
compares the actual forward plan before invoking migrations. It checks the
restricted runtime role afterwards and uses the maintained supervisor to admit
the replacement generation and verify stores, consumers and loopback readiness.
It never initializes fresh data or changes ingress. Keep the original disabled.
The candidate service remains disabled for boot until a separate acceptance
decision. Allow enough guest execution time for migration and the readiness
check. On failure or loss of the response, use Observe and retain the same
attempt directory. Then roll back the disk if the revision cannot be accepted.

Take the completion receipt's `compose_path`, `compose_sha256` and `image_id`
and the unchanged VM identifiers and origin into the existing
`Complete-SantaBackendInstallation` read-only finalizer from the **target**
checkout when refreshing the operator binding. Preserve the original binding
for rollback. Skip azd reinstall against existing data. See the
[installation readback contract](backend-installation-finalization.md).

## Rollback and live acceptance

Keep ingress closed while deciding whether to accept the revision. Verify
database census, queued and indexed state, generation identity and closed
loopback operation. Verify TLS, human MFA and the same Mac in Monitor only
under a separate bounded window. Return to deny-all afterwards. Accept traffic
only after the rollback decision. Restoring the original disk also restores the
pre-upgrade data and authority. Candidate-only changes are absent after rollback.

On induced migration or boot failure, deallocate and obtain fresh evidence
while preserving both disks. Run `rollback` in place of `upgrade`, using a
separately reviewed plan digest and `$vm_instance-rollback.json` as the stable
intent name. Confirm the original attachment, start the VM closed, and make the
same private selection available to the original adapter. Use the SHA-256 of the
exact selection file, which is also the candidate guest plan digest.

```bash
/usr/bin/python3 -I "$adapter" resume-original --selection "$selection" --plan-sha256 "$guest_plan_sha"
/usr/bin/python3 -I "$adapter" observe-original --selection "$selection" --plan-sha256 "$guest_plan_sha"
```

The original resume validates the original VM and disk through IMDS, verifies
the completed capture and original generation, and delegates to the existing
completion-gated backup resume. Observe can confirm that start without replay.
Revalidate current authority and the native Mac before accepting traffic.

The offline fixtures exercise recorded command sequencing, successful candidate
admission, failure before admission, and lost disk replies with read-only
reconciliation. Live qualification still needs actual candidate boot with
Secure Boot and vTPM, a real forward migration on the restored data, reboot
quiescence, actual failed-candidate disk reversal and original resume, and
separate TLS, MFA and native Mac checks.
