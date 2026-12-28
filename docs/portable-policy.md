# Configuration-only recovery for the one-Mac lab

Rebuild the VM from the template. Keep a small encrypted file containing the
Santa policy, and keep its recovery key separately. The file contains the sync
interval, batch size, sync incident severity and supported native rules,
including rule set names, messages, URLs and user and serial restrictions.
It excludes VM images, databases, event history, caches, accounts and
enrollment credentials. Treat free-text fields and URLs as private.

The guest commands below are for testing. Deployment integration and a
replacement VM trial are pending. The existing full-state recovery experiments
remain separate.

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
