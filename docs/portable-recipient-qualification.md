# Portable recovery recipient qualification

The maintained Linux authentication entry point is
[`verify_retained_backup.py`](../experiments/server/verify_retained_backup.py).
It accepts the retained ciphertext and the encrypted PKCS#8 recipient DER,
each with its own expected SHA-256 digest. It prompts on the terminal and
authenticates the ciphertext without writing plaintext. Compare the reported
recipient fingerprint with the original capture receipt.

## Host-local format qualification

**Pending:** A Linux PowerShell/.NET export using a non-ASCII passphrase
still needs an end-to-end round trip through the Linux command and its
interactive prompt. The existing
[Linux command fixture](../tests/test_restore_cipher.py) authenticates a
synthetic backup with OpenSSL-generated encrypted DER and supplies an ASCII
passphrase through a mocked prompt. The
[portable-key loader fixture](../tests/test_restore_quarantine.py) also uses
OpenSSL output and a mocked prompt. It checks that a wrong key digest skips
the prompt and that a wrong passphrase fails to unlock the key.

Use a fresh synthetic RSA-3072 key with exponent 65537 and a small synthetic
backup sealed by the existing producer fixture. In Linux PowerShell, export
the key with the same .NET character overload and PBES2 settings as
[`Export-SantaRecoveryRecipient.ps1`](../experiments/server/Export-SantaRecoveryRecipient.ps1)
(AES-256-CBC, HMAC-SHA-256 and 600,000 iterations). Use a synthetic passphrase
with a non-ASCII character to exercise UTF-8 compatibility. Keep the plaintext
private key in memory and give the fresh reader only the sealed backup and
encrypted export.

Use a root-owned, mode 0700 directory under root-owned ancestors with no
group or other write access. Use absolute canonical paths and root-owned,
mode 0600 input files. Pin the input digests and public fingerprint after generation. On an
approved Linux recovery host with the existing dependencies, run as root
from an interactive terminal in the trusted checkout.

```bash
python3 -E -s -B experiments/server/verify_retained_backup.py \
  --backup "$sealed_backup" --backup-sha256 "$expected_backup_sha256" \
  --portable-key "$encrypted_recipient" \
  --portable-key-sha256 "$expected_recipient_file_sha256"
```

Require exit zero, exact ciphertext digest and byte count, exact recipient
fingerprint and `plaintext_released: false`. For each rejection case, require
exit one, the generic `Santa backup authentication failed` diagnostic on
stderr, and empty stdout. Supply incorrect digests as valid 64-character
lowercase hex strings.

- Wrong encrypted key-file digest. Expect rejection before the passphrase
  prompt and before ciphertext verification begins.
- Wrong passphrase with the correct key-file digest. Expect the prompt, then
  rejection while unlocking the key.
- Wrong ciphertext digest with the correct key-file digest, passphrase and
  recipient. Expect rejection during ciphertext authentication after the key
  unlocks.
- Alternate synthetic recipient with its own correct key-file digest and
  passphrase and the original ciphertext digest. Expect the alternate key to
  unlock, then fail the recipient fingerprint check against the backup header.

Verify that the input bytes and directory inventory are unchanged. Enter
passphrases at the no-echo prompt and keep fixture files and terminal contents
private. A regular unprivileged Linux process can qualify the loader and
streaming authenticator using its own private directory. The root-only command
must be exercised separately.

## Native Windows to Linux qualification

The [native Windows fixture](../tests/Santa.WindowsRecoveryRecipient.Tests.ps1)
covers the DPAPI exporter and authentication of preexisting synthetic
ciphertext with Python on Windows. The recorded
[Windows job run](https://github.com/nathanmcnulty/azd-santa/actions/runs/46280535150/job/141401455399)
is evidence for that Windows fixture.

**Pending:** Windows-to-Linux transfer evidence is still required. Seal once
for a synthetic recipient, export that recipient on Windows under the
original DPAPI profile, then authenticate the same ciphertext with the unchanged
Linux command above. Pin both file digests and the public fingerprint on the
source before transfer. Verify both file digests on the Linux destination and
match the Linux receipt's fingerprint to the source pin. Record the exact
producer, exporter and reader revisions and runtime versions.

Use an approved existing same-host Linux environment, or obtain approval for
the destination and private transfer channel before moving the encrypted
files off-host. Deliver the passphrase separately through an approved
channel. Keep the DPAPI input and all plaintext key material on the source.
Perform the positive and rejection cases in a fresh Linux process with
only the approved encrypted inputs. Retain redacted outcomes and verify
cleanup on both sides. An approved same-host Linux run can provide evidence of
OS interoperability. Independent recipient custody requires a separately
authorized run in which an independent receiving operator takes custody of the
encrypted inputs and separately delivered passphrase, verifies the source pins,
and performs authentication under their own control.
