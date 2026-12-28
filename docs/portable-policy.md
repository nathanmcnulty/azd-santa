# Configuration-only recovery for the one-Mac lab

Rebuild the VM from the template. Keep a small encrypted file containing the
Santa policy, and keep its recovery key separately. The file contains the sync
interval, batch size, sync incident severity and supported native rules,
including rule set names, messages, URLs and user and serial restrictions.
It excludes VM images, databases, event history, caches, accounts and
enrollment credentials. Treat free-text fields and URLs as private.

## Choose backup or restore during setup

Follow the [one-Mac quickstart](zentral-quickstart.md) through automatic
registration. Use **one** of these commands in place of the usual `Up` line.
The guided command runs `azd up` for the nested VM. These options are
experimental. A [one-Mac recovery trial](backend-status.md#one-mac-recovery-trial-december-28-2026)
verified the storage, policy restore and rule delivery using separate setup
steps. The combined automatic registration workflow has only offline coverage.

For a new server, choose a file in an existing owner-only directory outside Git.

```powershell
& $server @lab @identity -Action Up -RegisterOperator -SetupSignIn -BackupKeyFile "$HOME/private/santa-recovery.json"
```

Keep that file in your organization's secure recovery storage. It holds the
key and storage location. Anyone with the file and backup data can read and
modify the policy. Losing the file and the VM makes the backups unusable.

**Before a planned replacement**, finish policy edits and run this on the
controller while the original VM is running.

```powershell
$copy = & $server @lab @device -Action Backup
$copy
```

This checks the separate recovery file against the VM and reads the encrypted
copy back from storage. Both `backed-up` and `unchanged` return a verified
archive name and byte count. Keep the name for restore. If the check fails,
keep the VM. If the hourly job is busy, wait for it to finish and run Backup
again. The command leaves the VM running and makes no Intune changes.

After verifying the snapshot, remove any temporary test rule and confirm
its removal on the Mac. Restore the original Intune configuration and verify
that sync is disabled on the Mac. Remove the maintenance schedule, stop
device sync on the server, then use Stop and Retire. A selected snapshot
taken before rule removal will restore that rule on the replacement.
Retire checks the recovery file and disconnects the old subnet from the
matching policy store before deleting the VM group. Keep the policy group
and use a new lab name. Recover the file with owner-only permissions (0600).
Use the same setup account for Azure CLI and delegated registration.

```powershell
& $server @lab @identity -Action Up -RegisterOperator -SetupSignIn -RestoreFrom "$HOME/private/santa-recovery.json"
```

Continue with sign-in and `Enroll`. The replacement selects the newest archive
by its UTC filename. For a planned move, add `-Snapshot $copy.name` to
`Up` to use the exact copy you verified.
The restore runs **before connecting Intune**. If setup stops, leave the Mac
disconnected and inspect the server. Never repeat enrollment after an
uncertain result.

## What runs automatically

The deployment creates a separate `rg-azd-santa-policy-<original lab>` group,
a storage account restricted to the VM subnet and a private `santa-policy`
container. This requires permission to create a custom role and assignment.
The VM identity can create and read blobs in that container. A replacement
moves storage access to the new subnet. Keep the store separate from VM
cleanup. Stored versions accrue storage charges until removed by an authorized
administrator. No automatic expiration runs.

Enrollment makes the first backup or restores the selected archive. The guest
timer checks hourly while the VM runs, verifies the previous encrypted copy
and uploads a new one only on change. Check the `azd-santa-policy.service`
journal for the last verified filename. A deallocated VM cannot run the job.
The first check after replacement can create a new baseline copy. Scheduled
reads check the configured operator without requiring a fresh browser session.
Restoring rules requires current Entra sign-in. The optional [maintenance timer](https-edge.md#schedule-maintenance) sends
failure alerts when the controller can reach its mail service.

## What the replacement needs

Use the same Entra tenant and operator, pinned Zentral revision and Mac.
Recreate HTTPS, sign-in and enrollment on the replacement. Keep the Mac
disconnected from the new server until restoration succeeds. The replacement
must have one unused Monitor enrollment, default settings and no rules.

The exporter refuses voting, CEL, bundle targets, tag scopes, scoped overrides
and changes outside the supported Monitor settings. A failure leaves the
previous archive alone. The worker accepts up to 10,000 rules and 8 MiB of
JSON. The local Docker relay also limits output to 256 KiB after base64
encoding. Check that the backup actually succeeded before retiring a VM.

## Guest check

Use a trusted Linux guest with the matching server scripts and Python
cryptography. Use absolute paths in private directories (0700, files 0600)
owned by the invoking account. Supply a random 32-byte binary recovery key
from separate secure storage and the selected enrollment's
`export.mobileconfig.intent.json`. The key must survive loss of the VM.
Never put the key itself in azd settings, arguments or logs.

From `experiments/server`, on the source guest, use a new archive name.

```sh
python3 policy_command.py backup --key "$key" --intent "$source_intent" --archive "$archive"
```

Keep the encrypted archive off the VM. On an approved replacement, use the
**new** enrollment intent. Inspect authenticates the file locally. Restore
requires a recent operator sign-in and applies only to the unused database.

```sh
python3 policy_command.py inspect --key "$key" --intent "$new_intent" --archive "$archive"
python3 policy_command.py restore --key "$key" --intent "$new_intent" --archive "$archive"
```

The worker checks the saved settings and rules against the archive inside
the database transaction. A mismatch rolls back the import. If the response
is lost, inspect the replacement before retrying. No command changes Intune
or reconnects a Mac. Device delivery still needs separate verification.
