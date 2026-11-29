"""One-device Monitor enrollment worker for an explicitly bound private runtime.

Called inside Django only after the host/caller verifies deployment and image
identity. This module never authenticates, changes ingress or publishes to MDM.
Only recipient-encrypted credentials may leave the worker. Original Unlicense.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import string
import stat
import uuid
from urllib.parse import urlsplit

SCOPE = 'azd-santa-pilot-enrollment-v1'
SOURCE = '88e67b3ce49033aab028029937a6e14f7c489073'
SUCCESSOR = 'c6339b39dad38f4948c74f86c6174e0c330e2958'
SUCCESSOR_IMAGE = 'sha256:09a2c01181d3fd975f36738608ca776f3a8a932002fa8e0fd2e9255ac83926ac'
DEVICE_BINDING = ('origin', 'serial', 'hardware_uuid', 'operator_username')


def need(condition):
    if not condition:
        raise ValueError('Pilot enrollment binding/state check failed')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def validate(request):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    need(type(request) is dict)
    keys = {'scope', 'nonce', 'deployment_sha256', 'origin', 'serial', 'hardware_uuid',
            'operator_username', 'recipient_public_key', 'source_commit'}
    if 'action' in request:
        need(request['action'] in ('revoke', 'reissue')
             and isinstance(request.get('previous_sha256'), str)
             and re.fullmatch('[0-9a-f]{64}', request['previous_sha256']))
        keys.update(('action', 'previous_sha256'))
        if 'predecessor_deployment_sha256' in request:
            need(request.get('source_commit') == SUCCESSOR
                 and isinstance(request['predecessor_deployment_sha256'], str)
                 and re.fullmatch('[a-f0-9]{64}', request['predecessor_deployment_sha256']))
            keys.add('predecessor_deployment_sha256')
    need(set(request) == keys)
    need(all(type(v) is str for v in request.values()) and request['scope'] == SCOPE)
    need(request['source_commit'] in (SOURCE, SUCCESSOR))
    need(re.fullmatch('[0-9a-f]{32}', request['nonce'])
         and re.fullmatch('[0-9a-f]{64}', request['deployment_sha256']))
    need(re.fullmatch('[A-Za-z0-9]{8,32}', request['serial']))
    need(str(uuid.UUID(request['hardware_uuid'])).upper() == request['hardware_uuid']
         and uuid.UUID(request['hardware_uuid']).int != 0)
    need(re.fullmatch('[A-Za-z0-9@.+_-]{1,150}', request['operator_username']))
    origin = request['origin']
    need(origin.isascii() and len(origin) <= 256)
    parsed = urlsplit(origin)
    need(parsed.scheme == 'https' and parsed.hostname and parsed.netloc == parsed.hostname
         and not parsed.path and not parsed.query and not parsed.fragment
         and re.fullmatch('[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?', parsed.hostname))
    value = request['recipient_public_key']
    need(len(value) <= 768)
    raw = base64.b64decode(value, validate=True)
    need(base64.b64encode(raw).decode() == value)
    key = serialization.load_der_public_key(raw)
    need(isinstance(key, rsa.RSAPublicKey) and key.key_size == 3072
         and key.public_numbers().e == 65537
         and key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) == raw)
    return hashlib.sha256(canonical(request)).hexdigest(), key


def seal(request, secret, configuration_id, enrollment_id):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    digest, key = validate(request)
    need(type(secret) is str and re.fullmatch('[A-Za-z0-9_-]{16,128}', secret))
    need(type(configuration_id) is int and type(enrollment_id) is int
         and 0 < configuration_id < 2**63 and 0 < enrollment_id < 2**63)
    payload = canonical(dict(context_sha256=digest, secret=secret,
                             configuration_id=configuration_id, enrollment_id=enrollment_id))
    need(len(payload) <= 318)  # RSA3072 OAEP SHA256 maximum plaintext.
    ciphertext = key.encrypt(payload, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                                  algorithm=hashes.SHA256(), label=None))
    return dict(scope=SCOPE, context_sha256=digest,
                recipient_sha256=hashlib.sha256(base64.b64decode(request['recipient_public_key'])).hexdigest(),
                configuration_id=configuration_id, enrollment_id=enrollment_id,
                ciphertext_base64=base64.b64encode(ciphertext).decode('ascii'))


def private_directory(path):
    path = Path(path)
    need(path.is_absolute())
    for item in (path, *path.parents):
        info = item.lstat()
        need(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)
             and info.st_uid in (0, os.getuid()) and not info.st_mode & 0o022)
    need(stat.S_IMODE(path.stat().st_mode) == 0o700 and path.stat().st_uid == os.getuid())
    return path


def write_new(path, value):
    raw = canonical(value)
    need(len(raw) <= 8192)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    sync_directory(Path(path).parent)


def sync_directory(path):
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def validate_envelope(envelope, request, configuration_id, enrollment_id):
    digest, _ = validate(request)
    need(type(envelope) is dict and set(envelope) == {
        'scope', 'context_sha256', 'recipient_sha256', 'configuration_id', 'enrollment_id', 'ciphertext_base64'})
    need(envelope['scope'] == SCOPE and envelope['context_sha256'] == digest
         and envelope['recipient_sha256'] == hashlib.sha256(base64.b64decode(request['recipient_public_key'])).hexdigest()
         and type(envelope['configuration_id']) is int and envelope['configuration_id'] == configuration_id
         and type(envelope['enrollment_id']) is int and envelope['enrollment_id'] == enrollment_id)
    value = envelope['ciphertext_base64']
    need(type(value) is str and len(value) == 512)
    raw = base64.b64decode(value, validate=True)
    need(len(raw) == 384 and base64.b64encode(raw).decode() == value)
    return envelope


def read_private(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
             and info.st_uid == os.getuid() and info.st_size <= 8192)
        return json.loads(stream.read(8193))


def models():
    from django.db import transaction
    from accounts.models import User, UserTOTP, UserWebAuthn
    from zentral.contrib.inventory.models import MetaBusinessUnit, EnrollmentSecret
    from zentral.contrib.santa.models import Configuration, Enrollment, EnrolledMachine, Rule
    return transaction, User, UserTOTP, UserWebAuthn, MetaBusinessUnit, EnrollmentSecret, Configuration, Enrollment, EnrolledMachine, Rule


def check_runtime(request):
    from django.conf import settings
    from base.deployment import version
    from zentral.conf import api_base_url
    import azd_santa_admission as admission
    import azd_santa_operator as policy
    need(not settings.DEBUG and version.strip() == request['source_commit']
         and api_base_url().rstrip('/') == request['origin'])
    admission.check()
    policy.check_security_store()
    _, User, TOTP, WebAuthn, *_ = models()
    user = User.objects.get(username=request['operator_username'], is_active=True, is_superuser=True)
    need(user.last_login is not None and (TOTP.objects.filter(user=user).exists()
                                        or WebAuthn.objects.filter(user=user).exists()))


def projection(request, *, authority=False):
    _, _, _, _, MBU, Secret, Configuration, Enrollment, Machine, Rule = models()
    name = 'azd-santa-pilot-' + request['nonce']
    configuration = Configuration.objects.get(name=name)
    need(configuration.client_mode == Configuration.MONITOR_MODE
         and configuration.get_local_config() == {'ClientMode': 1}
         and not configuration.client_certificate_auth
         and configuration.allowed_path_regex == '' and configuration.blocked_path_regex == '')
    if not authority:
        need(not Rule.objects.filter(configuration=configuration).exists())
    mbu = MBU.objects.get(name=name)
    enrollment = Enrollment.objects.get(configuration=configuration)
    secret = Secret.objects.get(pk=enrollment.secret_id)
    need(secret.meta_business_unit_id == mbu.pk and secret.serial_numbers == [request['serial']]
         and secret.udids == [str(uuid.UUID(request['hardware_uuid']))] and secret.quota == 1
         and (authority or secret.revoked_at is None) and secret.expired_at is None
         and secret.request_count in (0, 1))
    machines = list(Machine.objects.filter(enrollment=enrollment).values('serial_number', 'hardware_uuid'))
    need(len(machines) <= 1 and all(m['serial_number'] == request['serial']
         and str(m['hardware_uuid']).upper() == request['hardware_uuid'] for m in machines))
    return configuration, enrollment, secret


def token_digest(secret):
    return hashlib.sha256(secret.encode('ascii')).hexdigest()


def authority_projection(root, original_digest, expected, original_deployment=None):
    need(isinstance(original_digest, str) and re.fullmatch('[a-f0-9]{64}', original_digest))
    directory = private_directory(root / original_digest)
    original = read_private(directory / 'request.json')
    expected_source = SOURCE if original_deployment else expected['source_commit']
    need('action' not in original and validate(original)[0] == original_digest
         and all(original[key] == expected[key] for key in DEVICE_BINDING)
         and original['source_commit'] == expected_source
         and original['deployment_sha256'] == (original_deployment or expected['deployment_sha256']))
    if original_deployment:
        need(expected['source_commit'] == SUCCESSOR)
    configuration, enrollment, secret = projection(original, authority=True)
    original_envelope = read_private(directory / 'sealed.json')
    validate_envelope(original_envelope, original, configuration.pk, enrollment.pk)
    return configuration, enrollment, secret


def observe_authority(request, root, folder):
    proof = read_private(folder / 'authority.json')
    original_deployment = proof.get('original_deployment_sha256')
    configuration, enrollment, secret = authority_projection(root, proof['original_sha256'], request, original_deployment)
    target_state = 'revoked' if request['action'] == 'revoke' else 'active'
    observed = dict(original_sha256=proof['original_sha256'], configuration_id=configuration.pk,
                    enrollment_id=enrollment.pk, state=target_state, credential_sha256=token_digest(secret.secret))
    if original_deployment:
        observed['original_deployment_sha256'] = original_deployment
    need(proof == observed and (secret.revoked_at is not None) == (target_state == 'revoked'))
    if target_state == 'revoked':
        return dict(scope='santa-pilot-revocation-v1', context_sha256=validate(request)[0],
                    configuration_id=configuration.pk, enrollment_id=enrollment.pk, revoked=True)
    return validate_envelope(read_private(folder / 'sealed.json'), request, configuration.pk, enrollment.pk)


def change_authority(request, root, folder, operation, digest):
    previous_digest = request['previous_sha256']
    previous = private_directory(root / previous_digest)
    prior = read_private(previous / 'request.json')
    cross = request.get('predecessor_deployment_sha256')
    need(validate(prior)[0] == previous_digest and all(prior[key] == request[key] for key in DEVICE_BINDING)
         and prior['source_commit'] == (SOURCE if cross else request['source_commit'])
         and prior['deployment_sha256'] == (cross or request['deployment_sha256']))
    if operation == 'observe':
        need(read_private(previous / 'successor.json') == {'context_sha256': digest})
        need(read_private(private_directory(folder) / 'request.json') == request)
        return observe_authority(request, root, folder)

    action = request['action']
    previous_proof = read_private(previous / 'authority.json') if 'action' in prior else None
    expected_state = 'active' if action == 'revoke' else 'revoked'
    need((previous_proof is not None and previous_proof['state'] == expected_state)
         or (previous_proof is None and action == 'revoke'))
    original_digest = previous_proof['original_sha256'] if previous_proof else previous_digest
    original_deployment = cross or (previous_proof.get('original_deployment_sha256') if previous_proof else None)
    configuration, enrollment, selected = authority_projection(root, original_digest, request, original_deployment)
    if previous_proof:
        need(previous_proof['configuration_id'] == configuration.pk and previous_proof['enrollment_id'] == enrollment.pk)
    # One successor per exact prior operation, even if the DB result is unknown.
    # A stale or failed request requires inspection and never forks the chain.
    write_new(previous / 'successor.json', {'context_sha256': digest})
    sync_directory(previous)
    folder.mkdir(mode=0o700)
    sync_directory(root)
    write_new(folder / 'request.json', request)
    transaction, _, _, _, _, Secret, *_ = models()
    with transaction.atomic():
        secret = Secret.objects.select_for_update().get(pk=selected.pk)
        need(secret.secret == selected.secret and secret.revoked_at == selected.revoked_at
             and secret.expired_at is None and (secret.revoked_at is not None) == (expected_state == 'revoked'))
        if previous_proof:
            need(token_digest(secret.secret) == previous_proof['credential_sha256'])
        if action == 'revoke':
            from django.utils import timezone
            secret.revoked_at = timezone.now()
            changed = ['revoked_at']
            state = 'revoked'
        else:
            secret.secret = ''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(64))
            need(secret.secret != selected.secret)
            secret.revoked_at = None
            changed = ['secret', 'revoked_at']
            state = 'active'
            write_new(folder / 'sealed.json', seal(request, secret.secret, configuration.pk, enrollment.pk))
        proof = dict(original_sha256=original_digest, configuration_id=configuration.pk, enrollment_id=enrollment.pk,
                     state=state, credential_sha256=token_digest(secret.secret))
        if original_deployment:
            proof['original_deployment_sha256'] = original_deployment
        write_new(folder / 'authority.json', proof)
        sync_directory(folder)
        secret.save(update_fields=changed)
    return observe_authority(request, root, folder)


def run(request, checkpoint_root, operation):
    """create is once-only; observe never creates or reissues a credential."""
    digest, _ = validate(request)
    need(operation in ('create', 'observe'))
    root = private_directory(checkpoint_root)
    check_runtime(request)
    folder = root / digest
    if 'action' in request:
        return change_authority(request, root, folder, operation, digest)
    if operation == 'create':
        for kind, value in (('device', request['hardware_uuid']), ('serial', request['serial'])):
            identity_lock = root / (kind + '-' + hashlib.sha256(value.encode('ascii')).hexdigest())
            write_new(identity_lock, {'context_sha256': digest})
            sync_directory(root)
        folder.mkdir(mode=0o700)  # Exclusive durable attempt; do not replay.
        sync_directory(root)
        private_directory(folder)
        write_new(folder / 'request.json', request)
        transaction, _, _, _, MBU, Secret, Configuration, Enrollment, Machine, _ = models()
        name = 'azd-santa-pilot-' + request['nonce']
        with transaction.atomic():
            need(not Configuration.objects.filter(name=name).exists()
                 and not MBU.objects.filter(name=name).exists()
                 and not Machine.objects.filter(hardware_uuid=uuid.UUID(request['hardware_uuid'])).exists()
                 and not Machine.objects.filter(serial_number=request['serial']).exists()
                 and not Secret.objects.filter(udids__contains=[str(uuid.UUID(request['hardware_uuid']))]).exists()
                 and not Secret.objects.filter(serial_numbers__contains=[request['serial']]).exists())
            configuration = Configuration.objects.create(name=name, client_mode=Configuration.MONITOR_MODE)
            configuration.full_clean()
            mbu = MBU.objects.create(name=name)
            mbu.create_enrollment_business_unit()
            secret = Secret.objects.create(meta_business_unit=mbu, serial_numbers=[request['serial']],
                                           # Zentral normalizes sync URL UUIDs to lowercase
                                           # before its case-sensitive secret UDID check.
                                           udids=[str(uuid.UUID(request['hardware_uuid']))], quota=1)
            secret.full_clean()
            enrollment = Enrollment.objects.create(configuration=configuration, secret=secret)
            # Ciphertext is persisted before commit; observe verifies the DB
            # projection before returning it if the commit response was lost.
            write_new(folder / 'sealed.json', seal(request, secret.secret, configuration.pk, enrollment.pk))
    else:
        private_directory(folder)
        need(read_private(folder / 'request.json') == request)
    configuration, enrollment, _ = projection(request)
    envelope = read_private(folder / 'sealed.json')
    return validate_envelope(envelope, request, configuration.pk, enrollment.pk)
