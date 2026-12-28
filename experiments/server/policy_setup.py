"""Set up one guest timer after an attested Entra enrollment. Original Unlicense."""
import base64
import os
from pathlib import Path
import re
import subprocess
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

import operator_setup_host as host
import policy_command as command
import policy_store as store

KEY_ROOT = Path('/run')
OWNER = 0
ROOT = Path('/var/lib/azd-santa-policy')
UNIT = Path('/etc/systemd/system/azd-santa-policy')
SERVICE = """[Unit]
Description=Back up Santa configuration and rules
After=network-online.target docker.service

[Service]
Type=oneshot
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/azd-santa-policy
TimeoutStartSec=10min
ExecStart=/usr/bin/python3 -E -s -B /var/lib/azd-santa-policy/bin/policy_store.py backup --directory /var/lib/azd-santa-policy
"""
TIMER = """[Unit]
Description=Check Santa policy for changes every hour

[Timer]
OnCalendar=hourly
Persistent=true
RandomizedDelaySec=120

[Install]
WantedBy=timers.target
"""


def label(intent, account, name):
    return host.sha(command.policy.encode([intent['context_sha256'], account, name])).encode()


def recipient(context):
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    public = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    path = KEY_ROOT / ('azd-santa-policy-' + host.sha(public))
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    return dict(public=base64.b64encode(public).decode(), context=context.decode())


def receive(payload, context):
    host.need(re.fullmatch('[0-9a-f]{64}', payload['kid']))
    path = KEY_ROOT / ('azd-santa-policy-' + payload['kid'])
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as f:
        info = os.fstat(fd)
        host.need(info.st_uid == OWNER and info.st_mode & 0o777 == 0o600 and info.st_size < 4096)
        path.unlink()
        key = serialization.load_der_private_key(f.read(), password=None)
    raw = key.decrypt(base64.b64decode(payload['sealed'], validate=True),
                      padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=context))
    host.need(len(raw) == 32)
    return raw


def activate():
    for suffix, body in (('.service', SERVICE), ('.timer', TIMER)):
        path = UNIT.with_suffix(suffix)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(fd, 'w') as f:
            f.write(body)
    for args in (['daemon-reload'], ['enable', '--now', UNIT.name+'.timer'],
                 ['is-active', '--quiet', UNIT.name+'.timer']):
        subprocess.run(['/usr/bin/systemctl', *args], check=True, capture_output=True, timeout=45)


def run(payload):
    intent, account, name = payload['intent'], payload['account'], payload['name']
    host.need(os.geteuid() == 0 and re.fullmatch('[a-z0-9]{3,24}', account)
              and (name in (None, 'latest', 'backup-now') or store.NAME.fullmatch(name)))
    command.attest(intent)
    context = label(intent, account, name)
    if payload['action'] == 'recipient':
        return recipient(context)
    if name == 'backup-now':
        import fcntl
        import hmac
        host.need(payload['action'] == 'backup')
        key = receive(payload, context)
        # Share the scheduled job's lock. Verify the external recovery file
        # against the guest before reading policy or writing to Blob storage.
        fd = os.open(command.pilot.private_directory(ROOT), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            host.need(hmac.compare_digest(key, command.read(ROOT / 'recovery.key', 32))
                      and command.read(ROOT / 'account', 64) == account.encode()
                      and host.loads(command.read(ROOT / 'export.mobileconfig.intent.json', 16384)) == intent)
            return store.backup(intent, key, account, ROOT)
        finally:
            os.close(fd)
    host.need(payload['action'] == 'install')
    key = receive(payload, context)
    # Never replace an existing installation or timer.
    for path in (ROOT, UNIT.with_suffix('.service'), UNIT.with_suffix('.timer')):
        host.need(not os.path.lexists(path))
    if name == 'latest':
        name = store.latest(account)
    if name:
        store.recover(intent, key, account, name, False)
    ROOT.mkdir(mode=0o700)
    folder = ROOT / 'bin'
    folder.mkdir(mode=0o700)
    for filename in ('operator_setup_host.py', 'pilot_enrollment.py', 'portable_policy.py',
                     'policy_command.py', 'policy_store.py'):
        command.publish(folder / filename, Path(__file__).with_name(filename).read_bytes())
    command.publish(ROOT / 'recovery.key', key)
    command.publish(ROOT / 'export.mobileconfig.intent.json', host.encoded(intent))
    command.publish(ROOT / 'account', account.encode())
    if name:
        result = store.recover(intent, key, account, name, True)
    else:
        result = store.backup(intent, key, account, ROOT)
    activate()
    return dict(result, timer='hourly')
