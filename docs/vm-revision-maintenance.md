# Selected VM backup and revision maintenance

This path is for the optional private Azure VM with a single 32 GiB Standard
SSD OS disk, Trusted Launch and no data disks. Keep the original VM resource
and instance, network, OS disk and original application generation. Maintain the
one-Mac Monitor boundary and deny-all ingress during maintenance.

The repository supports generation-bound native capture and authenticated
off-host backup. The revision planner checks a reviewed replacement disk,
plans one OS-disk change and observes the attachment. Preparing and qualifying
a replacement backend generation on a clone still requires a separate
maintenance procedure. The synthetic Compose image transition has no authority
to adopt the selected production-style project or run its migrations.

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

## Preserve the original and prepare a candidate

While the captured runtime is cold, deallocate the exact VM and verify its
power state. Set the VM OS disk deletion option to **Detach** in a separately
reviewed Azure operation and verify the readback. Preserve a private incremental
snapshot of the exact original disk in independent backup storage. Deny export
and public access. Create the candidate OS disk as a copy of that snapshot.
Preserve the original untouched. This keeps the database and app generation
together for rollback. [Azure OS-disk swap](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/os-disk-swap)

Prepare the new backend revision on the isolated candidate. A live acceptance
run must prove a supported migration and deliberate admission of the target's
manifest, generation and systemd unit. That staging and generation-rebinding
adapter is still missing. Stop here if the only available input is an image
tag, a successful fresh install, or a disk copy with the original generation.
Keep the original disk disconnected from all other hosts, and keep all
application ingress closed. Preserve reviewed candidate evidence before cutover.

## Plan, change and observe the attachment

Use a trusted private directory. Export fresh **ARM shape** resource GET responses
as the following keys in the evidence file. Use the selected tenant/account and
check the instance view independently before making the file. Keep any VM or
disk identifiers private.

| Evidence key | Source |
| --- | --- |
| `facts` | Endpoint facts produced by [the maintained ARM selector](azure-https-endpoint.md) |
| `vm`, `original`, `candidate`, `snapshot` | Exact ARM GETs for the VM, both disks and snapshot |
| `nsg`, `nic`, `subnet` | Exact ARM GETs for the network resources in the VM's owned group |
| `power_state` | The VM instance-view power status code, which must be `PowerState/deallocated` |

The private pins file uses `vm_instance_id`, `original_disk` and
`candidate_disk` (each with `id` and `unique_id`), `snapshot_id`,
`snapshot_unique_id`, `original_manifest_sha256`,
`original_generation_sha256`, `ciphertext_sha256`, `original_revision`,
`candidate_revision` and `candidate_review_sha256`. Use reviewed source-bundle
SHA-256 values for the revisions. Pin independently reviewed evidence. The
candidate review is a private JSON record with scope
`azd-santa-vm-candidate-disk-review-v1`, `disk` (same shape as the candidate
disk pin), `snapshot_unique_id`, `original_generation_sha256`,
`source_bundle_sha256`, `image_id`, `manifest_sha256` and `generation_sha256`.
Create it from observed staging evidence after verifying the candidate.
The planner validates its binding. ARM attachment readback alone cannot verify
the guest revision or health.

```bash
python3 experiments/server/vm_revision_maintenance.py upgrade \
  --evidence "$evidence" --pins "$pins" --request "$request" \
  --completion "$completion" --capture "$capture" --authentication "$authentication" \
  --candidate-review "$candidate_review"
```

An upgrade plan names the exact Azure CLI argument vector. Save it privately,
recheck all inputs immediately before running the reviewed command, and exclude
concurrent ARM changes during the operation. The planner makes no network calls
and performs no write. It expects the attached disk to report `Reserved` on
the deallocated VM and the other disk to report `Unattached`. [Azure disk states](https://learn.microsoft.com/en-us/rest/api/compute/disks/update?view=rest-compute-2025-04-01#diskstate) If command acceptance is uncertain, collect fresh
readbacks and use `observe` with the same pins before any new action. Observe
reports the attachment and the revision pinned to that disk. Preserve evidence
and stop on any third disk, changed VM instance, opened ingress or disk drift.

## Validate and roll back

Boot the candidate with closed ingress. Verify the actual VM and disk, new
source and image, admitted manifest and generation, migrations and database
census, Elasticsearch and queues, and loopback readiness. Verify trusted TLS,
human MFA and one-Mac Monitor sync only in a separately approved bounded window.
Do not accept live writes until the rollback decision is made. Rolling back
restores the pre-upgrade point in time and discards candidate-only data and
authority changes from the active service.

On a boot or health failure, close the window if opened, deallocate the VM,
retain the candidate and gather fresh ARM evidence. Run the same planner with
`rollback` and the same pins. Review and run its one disk-change command, then
use `observe` and confirm the original disk. Boot closed and verify the original
manifest, container identities and data. A cold-capture hold may require the
completion-gated original resume described above. Verify current authority,
TLS, MFA and the same Mac before accepting traffic. Keep the candidate and
backup until the outcome is resolved.

Offline coverage checks exact backup receipt binding, candidate ancestry, the
successful attachment transition and an unhealthy-candidate rollback after
deallocation. Live qualification still needs one selected generation's
capture and isolated restore, candidate preparation and migration, attachment
and boot, an induced failure and original-generation recovery, then closed
network and native Mac readback. The retired pilot snapshot's managed-disk
recreation provides separate infrastructure evidence.
