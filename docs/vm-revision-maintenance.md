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
access. Verify the selected Elasticsearch cluster has a materialized open index.
Database-only SCIM seeding does not create one. For a disposable synthetic
rehearsal, complete the existing loopback Santa fixture and observe an indexed
event before the capture. Use a fresh destination under a root-controlled
parent and use the
public DER of the independently held recovery recipient.

```bash
/usr/bin/python3 -I "$controller" backup --manifest "$manifest" --sha256 "$manifest_sha" \
  --vm-id "$vm_id" --vm-instance-id "$vm_instance" \
  --recipient-public-der "$recipient_public_der" --destination "$destination"
```

Collect the original bytes of `backup-request.json`, that operation's
`maintenance-complete.json` and the capture's `complete.json`. Check the exact
selected generation and completed stop. Timeout or failure requires observing the
same request and operation directory. Before deallocating the VM, retrieve
the [redacted stage and exit receipts](cold-backup.md#observe-an-interrupted-capture).
Preserve partial output and the selected images. Use the [capture evidence](private-native-capture-qualification.md) and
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

## Recovery-builder prerequisites

Use the maintained private HTTPS deployment export (`*.arm-facts.json`) and
the machine-produced operator binding for that same VM and installed
generation. Use the original bytes of `backup-request.json`,
`maintenance-complete.json`, and `complete.json` for one completed capture,
plus the independent verifier JSON from above. Preserve the local ciphertext
on the original OS disk for completion-gated resume. Successive operations
need a new completed capture and the matching operator binding for the
currently admitted generation. The older off-host upload selector is tied to
the original installer layout. For a replacement generation, supply the
exact capture receipts and authenticated ciphertext using existing approved
private recovery transfer before running the next operation.

Use the original upstream lock and a separately reviewed target server
checkout with its own upstream lock, matching runtime controller and locally
present target image ID. The default pin is `88e67b3`. The
[integrated operator runbook](integrated-operator.md) selects the exact
qualified `c6339b3` successor artifact and matching tools. The operator checks the
pair before contacting Azure and the guest checks it against the installed
manifest and exact images before staging. Review the actual forward migration
code and supply its ordered Django list as JSON `[[app_label, migration_name],
…]` from an isolated restore of the captured schema. An empty `[]` is only
for an independently verified schema-neutral transition.

Keep deny-all ingress and the one-Mac Monitor boundary. Once the capture
completes, disable the **stopped** original unit without removing it, then
deallocate the VM. Use an existing privileged guest session for the disable,
or the approved recovery-builder Run Command path.

```bash
systemctl disable azd-santa-runtime.service
systemctl show azd-santa-runtime.service -p ActiveState -p SubState -p UnitFileState
```

Require inactive, dead and disabled. On the selected VM, set the OS disk
deletion option to **Detach** and verify it. Retain one private incremental
snapshot of the exact cold OS disk in the independent backup group, with export
and public access denied. Create the candidate managed disk as a copy of that
snapshot. Both disks must use Linux Gen2 Trusted Launch, 32 GiB Standard SSD
and platform-managed encryption in the selected region. Verify sufficient guest
disk space for the target image before starting. The target image must be loaded
by exact ID on the candidate boot before candidate Apply. The workflow stages
code and selection files through bounded Run Command, while image transfer
uses the existing [retained image import](offhost-ciphertext-retention.md).
[Azure CLI OS-disk swap](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/os-disk-swap) · [Trusted Launch VM guest state](https://learn.microsoft.com/en-us/azure/virtual-machines/trusted-launch-faq)

## One operator entry point

Run from a Linux workstation with Python, the repository's crypto dependency,
Azure CLI, an existing authenticated commercial Azure user session, and the
existing selected-resource read, VM update and Run Command permissions. This
lane performs no live changes. These commands are for the separately approved
recovery-builder run. Use one persistent mode-0700 journal directory for this
VM across all revisions.

```bash
umask 077
mkdir -p "$journal"
revision=(python3 experiments/server/vm_revision_operator.py --journal "$journal")
"${revision[@]}" prepare \
  --owned-export "$facts" --deployment-binding "$binding" --account "$account" \
  --request "$request" --completion "$completion" --capture "$capture" \
  --authentication "$authentication" --snapshot "$snapshot_id" --candidate-disk "$candidate_disk_id" \
  --original-lock "$original_lock" --target-source "$reviewed_checkout/experiments/server" \
  --target-image "$target_image_id" --migration-review "$reviewed_migration_list"
```

Review the reported revision pair, migration plan digest and disk plan digest.
Set `operation` from the result and use the immutable VM instance ID from the
owned export. The command reads the selected ARM graph and derives the
disk/backup pins. It does not swap a disk. Use `disk-plan` if fresh review is
needed.

```bash
"${revision[@]}" disk-plan "$vm_instance" "$operation" upgrade
"${revision[@]}" disk-apply "$vm_instance" "$operation" upgrade --approved "$disk_plan_sha"
"${revision[@]}" disk-observe "$vm_instance" "$operation" upgrade
```

Apply rechecks the owned graph, exact closed NSG, disk lineage, deallocated
power status and VM version before recording exclusive intent and submitting
`az vm update --os-disk`. [Azure disk states](https://learn.microsoft.com/en-us/rest/api/compute/disks/update?view=rest-compute-2025-04-01#diskstate)

If the result is lost, run Observe against the same operation. Seeing the prior
disk leaves the write unresolved. Seeing the exact target after successful
provisioning records an observation alongside the original intent. Earlier
unresolved writes block new swaps across generations. A new capture and disk
pair produce a distinct operation without deleting any earlier journal.
Keep other operators and automation away from the VM during the change.
Reconcile any older flat journal before adopting this entry point. A legacy
intent found in the selected journal root blocks new swaps without a matching
observation.
Actual attach and boot remain live acceptance gates.

After the candidate attachment is observed, start only the selected VM. Keep
the listener closed, verify ARM and that the target image is loaded, then use
the same entry point.

```bash
az vm start --ids "$vm_id" --subscription "$subscription"
"${revision[@]}" guest-stage "$vm_instance" "$operation"
"${revision[@]}" guest-apply "$vm_instance" "$operation" --approved "$guest_plan_sha"
"${revision[@]}" guest-observe "$vm_instance" "$operation"
```

Guest Stage uses IMDS to verify the boot disk, matches the original manifest
and generation to the capture, and computes the selection and private file
digests on the guest. It stages the exact source bundle, removes only its
temporary upload chunks, and prints the guest plan digest. Review that digest
before Apply. Apply records local and guest intent and submits one bounded
systemd job. Observe can be repeated on the same attempt. A timeout, missing
receipt, or failed migration leaves the attempt preserved and blocks replay.
[Azure IMDS storage profile](https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service?tabs=linux)

The guest job reuses the dependency containers and volumes, replaces the three
app containers, checks the actual forward plan before migrating, verifies the
restricted runtime role and admits the new generation through the maintained
supervisor. Verify loopback readiness, migrations, data census, queues and
indexed state. Verify Trusted Launch Secure Boot and vTPM after boot. Refresh
the candidate operator binding from the successful Observe result's nested receipt
`compose_path`, `compose_sha256` and `image_id` using
`Complete-SantaBackendInstallation` from the integrated checkout. Keep the original
binding. Use a separately approved bounded window for TLS, human MFA and the
same Mac's Monitor sync. Return to deny-all and decide acceptance before
allowing live writes. [Installation readback contract](backend-installation-finalization.md)

## Induced failure, original resume and cleanup

To test rollback, use a reviewed isolated candidate failure while ingress is
closed. Deallocate the VM and require `PowerState/deallocated`. Preserve the
candidate for inspection. Use the same operation with the reviewed rollback
plan digest.

```bash
az vm deallocate --ids "$vm_id" --subscription "$subscription"
"${revision[@]}" disk-plan "$vm_instance" "$operation" rollback
"${revision[@]}" disk-apply "$vm_instance" "$operation" rollback --approved "$rollback_plan_sha"
"${revision[@]}" disk-observe "$vm_instance" "$operation" rollback
az vm start --ids "$vm_id" --subscription "$subscription"
"${revision[@]}" original-stage "$vm_instance" "$operation"
"${revision[@]}" original-resume "$vm_instance" "$operation" --approved "$original_selection_sha"
"${revision[@]}" original-observe "$vm_instance" "$operation"
```

Require original disk attachment before boot. Original Stage derives the same
original-generation input from the retained disk. Original Resume checks the
exact backup hold and delegates to the completion-gated startup. Confirm the
original manifest, image, data and container generation while ingress remains
closed. Candidate-only writes, including revocations, are absent from the
original disk. Complete [authority reconciliation](#reconcile-authority-before-reopening)
before opening an application window.

For a disposable failed candidate, retain its receipts and read back the exact
pinned candidate disk. Delete it only after it is confirmed **Unattached**,
has no `managedBy`, matches its pinned unique ID and the selected VM's ARM
readback names the retained original disk. Run the following only after
retention and deletion are approved. Keep the original, independent snapshot,
off-host backup and all operation journals.

```bash
az disk show --ids "$candidate_disk_id" --subscription "$subscription" \
  --query '{id:id,uniqueId:uniqueId,managedBy:managedBy,diskState:diskState}'
az disk delete --ids "$candidate_disk_id" --subscription "$subscription" --yes
az disk wait --ids "$candidate_disk_id" --subscription "$subscription" --deleted --timeout 300
az vm deallocate --ids "$vm_id" --subscription "$subscription"
az vm get-instance-view --ids "$vm_id" --subscription "$subscription" \
  --query 'instanceView.statuses[?starts_with(code, `PowerState/`)].code'
```

If either disk remains attached or a prior write is unresolved, preserve both
and reconcile. If a candidate is accepted, retain the old disk until the
rollback window ends. The candidate controller bundle is part of the admitted
unit and must stay on that disk. The operation does not delete guest bundles
or journals. Temporary frame files are removed by the workstation, and
successful guest Stage removes upload chunks. Failed staging retains them.


### Reconcile authority before reopening

Keep the NSG at deny-all and the public listener stopped. A restored database
can make a revoked bearer, administrator session, factor or token usable again.
Use the capture boundary and retained post-capture journals and receipts to
account for every affected Santa enrollment and administrator change. Carry
forward every revocation and replace credentials whose status is uncertain.
Keep issued credentials and test evidence in owner-private storage.

For the same selected Santa enrollment, use the original deployment binding
and the retained, verified local enrollment intent that matches the restored
guest checkpoint. If the restored row is active, run the maintained [Revoke operation](one-mac-authority.md#issue-revoke-or-replace)
with that intent and obtain its verified receipt. Use Reissue only from the
verified revoked intent when a fresh bearer is needed. Use new private output
paths and leave both histories intact. If the intent, row, or outcome cannot
be verified, keep activation blocked and preserve the evidence for review.

Verify old bearers against their matching enrollment over isolated loopback
while ingress stays closed. Require HTTP 403 from the actual Santa sync
endpoint and confirm a fresh replacement can sync if one was issued. A failed
connection or a journal entry alone cannot establish rejection. For affected
administrators, require a supported, independently verified reconciliation of
access, sessions, factors and tokens. The disk commands provide no general
authority reconciliation. If the change history is incomplete or any required
reconciliation or rejection check is unavailable, keep activation blocked.
After this gate passes, the bounded window can be used for fresh browser MFA
and independent one-Mac Monitor delivery and removal checks.
