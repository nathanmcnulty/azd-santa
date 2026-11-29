"""Exercise the portable recipient handoff within the volatile hosted fixture."""
import hashlib
import json
import os
from pathlib import Path
import pty
import secrets
import select
import subprocess
import termios
import time

PYTHON = '/usr/bin/python3'
UNLOCK = b'Recovery key passphrase: '
REJECTED = b'Synthetic portable recipient recovery failed.\n'


def terminal(argv, exchanges=(), *, seconds=360):
    """Supply only expected prompts, after the child disables terminal echo."""
    master, slave = pty.openpty()
    try:
        with subprocess.Popen(argv, stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              start_new_session=True,
                              env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C.UTF-8'}) as child:
            deadline = time.monotonic() + seconds
            try:
                for prompt, password in exchanges:
                    observed = b''
                    while len(observed) < len(prompt):
                        assert select.select([child.stdout], [], [], max(0, deadline - time.monotonic()))[0]
                        chunk = os.read(child.stdout.fileno(), len(prompt) - len(observed))
                        assert chunk
                        observed += chunk
                        assert prompt.startswith(observed)
                    assert not termios.tcgetattr(slave)[3] & termios.ECHO
                    assert os.write(master, password + b'\n') == len(password) + 1
                    # getpass prints a newline to the prompt stream, even with echo disabled.
                    assert select.select([child.stdout], [], [], max(0, deadline - time.monotonic()))[0]
                    assert os.read(child.stdout.fileno(), 1) == b'\n'
                output, _ = child.communicate(timeout=max(0, deadline - time.monotonic()))
                assert not select.select([master], [], [], 0)[0]
                return child.returncode, output
            finally:
                if child.poll() is None:
                    child.kill()
    finally:
        os.close(slave)
        os.close(master)


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def export(server, private, fingerprint, bundle, password):
    command = [PYTHON, '-B', str(server / 'restore_recipient_key.py'), '--recipient-key', str(private),
               '--recipient-sha256', fingerprint, '--output', str(bundle)]
    prompts = ((b'New recovery key passphrase: ', password), (b'Repeat recovery key passphrase: ', password))
    code, output = terminal(command, prompts, seconds=30)
    digest = sha(bundle)
    assert code == 0 and json.loads(output) == {
        'scope': 'azd-santa-portable-recipient-key-v1', 'recipient_sha256': fingerprint,
        'encrypted_key_sha256': digest,
    }
    return digest


def generate_decoy(private, public):
    for args in (
        ['genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:3072', '-outform', 'DER', '-out', str(private)],
        ['pkey', '-inform', 'DER', '-in', str(private), '-pubout', '-outform', 'DER', '-out', str(public)],
    ):
        subprocess.run(['/usr/bin/openssl', *args], check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=30)


def exercise(server, producer, scratch, capture, stage):
    private = scratch / 'recipient-private.der'
    original = scratch / 'recipient.pem'
    bundle = scratch / 'recipient-encrypted.der'
    decoy, decoy_public, replacement = (scratch / name for name in (
        'decoy-private.der', 'decoy-public.der', 'replacement-encrypted.der'))
    password = secrets.token_hex(32).encode('ascii')
    fingerprint = capture['recipient_sha256']
    try:
        # Generate no additional plaintext key in the orchestration process.
        subprocess.run(['/usr/bin/openssl', 'pkcs8', '-topk8', '-nocrypt', '-in', str(original),
                        '-outform', 'DER', '-out', str(private)], check=True, timeout=30,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        encrypted_digest = export(server, private, fingerprint, bundle, password)
        generate_decoy(decoy, decoy_public)
        decoy_fingerprint = sha(decoy_public)
        assert decoy_fingerprint != fingerprint
        replacement_digest = export(server, decoy, decoy_fingerprint, replacement, password)
        assert replacement_digest != encrypted_digest
    finally:
        for path in (original, private, decoy):
            path.unlink(missing_ok=True)
    for path in (original, private, decoy):
        assert not os.path.lexists(path)

    command = [PYTHON, '-B', str(Path(__file__).with_name('physical_quarantine.py')), 'extract',
               str(server), str(producer), str(scratch), capture['ciphertext_sha256'],
               str(capture['ciphertext_bytes'])]
    for case, candidate, digest, exchanges in (
        ('wrong-passphrase', bundle, encrypted_digest, ((UNLOCK, password + b'0'),)),
        ('wrong-key', replacement, replacement_digest, ((UNLOCK, password),)),
        ('replaced-bundle', replacement, encrypted_digest, ()),
    ):
        destination = scratch / case
        assert terminal(command + [str(candidate), digest, fingerprint, str(destination)], exchanges) == (1, REJECTED)
        assert not os.path.lexists(destination)
    stage('Wrong passphrase, wrong recipient and replaced bundle failed without quarantine output')
    destination = scratch / 'quarantine'
    assert terminal(command + [str(bundle), encrypted_digest, fingerprint, str(destination)],
                    ((UNLOCK, password),)) == (0, b'')
    receipt = json.loads((destination / 'complete.json').read_bytes())
    assert receipt['ciphertext_sha256'] == capture['ciphertext_sha256']
    assert receipt['ciphertext_bytes'] == capture['ciphertext_bytes']
    stage('Fresh reader unlocked the portable key and quarantined the same native ciphertext')
