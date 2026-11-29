"""Offline crypto and irreversible-boundary tests; no Django/cloud side effects."""
import base64
import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
import textwrap
from unittest.mock import patch
from unittest.mock import MagicMock
from types import SimpleNamespace
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'experiments/server'))
import pilot_enrollment as pilot
from prepare_core_build import SYNC_GUARD
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


class EnrollmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=3072)

    def request(self):
        return dict(scope=pilot.SCOPE, nonce='a' * 32, deployment_sha256='b' * 64,
                    origin='https://santa.example.invalid', serial='SYNTHETIC123',
                    hardware_uuid='AABBCCDD-1111-4111-8111-AABBCCDDEEFF', operator_username='synthetic',
                    source_commit=pilot.SOURCE,
                    recipient_public_key=base64.b64encode(self.key.public_key().public_bytes(
                        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode())

    def test_real_recipient_crypto_and_context_binding(self):
        request = self.request()
        secret = 'SYNTHETIC_CANARY_NOT_A_CREDENTIAL'
        envelope = pilot.seal(request, secret, 3, 7)
        self.assertNotIn(secret, json.dumps(envelope))
        self.assertLess(len(pilot.canonical(envelope)), 1500)
        clear = self.key.decrypt(base64.b64decode(envelope['ciphertext_base64']),
                                padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
        payload = json.loads(clear)
        self.assertEqual(payload, dict(context_sha256=pilot.validate(request)[0], secret=secret,
                                       configuration_id=3, enrollment_id=7))
        changed = dict(request, serial='OTHERDEVICE123')
        self.assertNotEqual(pilot.validate(changed)[0], payload['context_sha256'])

    def test_ciphertext_cannot_be_decrypted_by_other_recipient_or_after_tampering(self):
        envelope = pilot.seal(self.request(), 'SYNTHETIC_CANARY_123', 3, 7)
        cipher = base64.b64decode(envelope['ciphertext_base64'])
        other = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        with self.assertRaises(ValueError):
            other.decrypt(cipher, oaep)
        with self.assertRaises(ValueError):
            self.key.decrypt(bytes([cipher[0] ^ 1]) + cipher[1:], oaep)

    def test_readback_envelope_cannot_export_extra_plaintext_or_wrong_recipient(self):
        request = self.request()
        envelope = pilot.seal(request, 'SYNTHETIC_CANARY_123', 3, 7)
        self.assertEqual(pilot.validate_envelope(envelope, request, 3, 7), envelope)
        for changes in ({'unexpected_plaintext': 'SYNTHETIC_CANARY_123'},
                        {'recipient_sha256': '0' * 64}, {'context_sha256': '0' * 64},
                        {'ciphertext_base64': 'A' * 508}, {'configuration_id': True},
                        {'enrollment_id': 9}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                pilot.validate_envelope(dict(envelope, **changes), request, 3, 7)

    def test_rejects_unbound_malformed_or_broadened_requests(self):
        for changes in ({'source_commit': '0' * 40}, {'serial': '*'},
                        {'hardware_uuid': '00000000-0000-0000-0000-000000000000'},
                        {'hardware_uuid': 'not-a-uuid'}, {'deployment_sha256': ''},
                        {'origin': 'https://santa.example.invalid/?secret=CANARY'},
                        {'origin': 'https://santa.example.invalid:443'},
                        {'origin': 'http://santa.example.invalid'}, {'scope': 'other'},
                        {'nonce': '../other'}, {'recipient_public_key': 'CANARY'}, {'extra': 'CANARY'}):
            with self.subTest(changes=changes), self.assertRaises((ValueError, TypeError)):
                pilot.validate(dict(self.request(), **changes))

    def test_rejects_weak_recipient_and_oversized_secret(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        raw = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        with self.assertRaises(ValueError):
            pilot.validate(dict(self.request(), recipient_public_key=base64.b64encode(raw).decode()))
        with self.assertRaises(ValueError):
            pilot.seal(self.request(), 'x' * 129, 3, 7)

    def test_projection_accepts_real_django_uuid_values_and_rejects_foreign_machine(self):
        request = self.request()
        types = [MagicMock() for _ in range(10)]
        _, _, _, _, mbu, secret, config, enrollment, machine, rule = types
        config.MONITOR_MODE = 1
        config.objects.get.return_value = SimpleNamespace(
            pk=3, client_mode=1, get_local_config=lambda: {'ClientMode': 1},
            client_certificate_auth=False, allowed_path_regex='', blocked_path_regex='')
        mbu.objects.get.return_value = SimpleNamespace(pk=4)
        enrollment.objects.get.return_value = SimpleNamespace(pk=7, secret_id=8)
        secret.objects.get.return_value = SimpleNamespace(meta_business_unit_id=4,
            serial_numbers=[request['serial']], udids=[str(uuid.UUID(request['hardware_uuid']))], quota=1,
            revoked_at=None, expired_at=None, request_count=1)
        rule.objects.filter.return_value.exists.return_value = False
        values = machine.objects.filter.return_value.values
        values.return_value = [{'serial_number': request['serial'],
                                'hardware_uuid': uuid.UUID(request['hardware_uuid'])}]
        with patch.object(pilot, 'models', return_value=types):
            self.assertEqual(pilot.projection(request)[0].pk, 3)
            values.return_value = [{'serial_number': 'OTHERDEVICE123',
                                    'hardware_uuid': uuid.UUID(request['hardware_uuid'])}]
            with self.assertRaises(ValueError):
                pilot.projection(request)

    def test_create_refuses_existing_machine_before_creating_configuration_or_secret(self):
        for hardware_collision in (True, False):
            types = [MagicMock() for _ in range(10)]
            _, _, _, _, mbu, secret, config, enrollment, machine, _ = types
            config.objects.filter.return_value.exists.return_value = False
            mbu.objects.filter.return_value.exists.return_value = False
            machine.objects.filter.return_value.exists.side_effect = [hardware_collision, True]
            with patch.object(pilot, 'private_directory', return_value=MagicMock()), \
                 patch.object(pilot, 'sync_directory'), patch.object(pilot, 'write_new'), \
                 patch.object(pilot, 'check_runtime'), patch.object(pilot, 'models', return_value=types):
                with self.assertRaises(ValueError):
                    pilot.run(self.request(), '/unused-private-root', 'create')
                config.objects.create.assert_not_called()
                mbu.objects.create.assert_not_called()
                secret.objects.create.assert_not_called()
                enrollment.objects.create.assert_not_called()

    @unittest.skipIf(os.name == 'nt', 'Production checkpoint permissions are Linux-specific')
    def test_revoke_reissue_preserves_enrollment_and_pinned_sync_guard_rejects_old(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = self.request()
            first_digest = pilot.validate(first)[0]
            folder = root / first_digest
            folder.mkdir(mode=0o700)
            old = 'A' * 64
            pilot.write_new(folder / 'request.json', first)
            pilot.write_new(folder / 'sealed.json', pilot.seal(first, old, 3, 7))
            row = SimpleNamespace(pk=8, secret=old, revoked_at=None, expired_at=None, save=MagicMock())
            types = [MagicMock() for _ in range(10)]
            secret = types[5]
            secret.objects.select_for_update.return_value.get.return_value = row

            class PermissionDenied(Exception):
                pass

            def check(token):
                secret.objects.filter.return_value.first.return_value = (
                    SimpleNamespace(is_revoked=row.revoked_at is not None, is_expired=False)
                    if token == row.secret else None)
                exec(textwrap.dedent(SYNC_GUARD), {'EnrollmentSecret': secret, 'PermissionDenied': PermissionDenied,
                     'self': SimpleNamespace(enrollment_secret_secret=token)})

            revoke = dict(first, nonce='b' * 32, action='revoke', previous_sha256=first_digest)
            reissue = dict(first, nonce='c' * 32, action='reissue', previous_sha256=pilot.validate(revoke)[0],
                           source_commit=pilot.SUCCESSOR, deployment_sha256='b'*64,
                           predecessor_deployment_sha256=first['deployment_sha256'])
            projection = lambda *_, **__: (SimpleNamespace(pk=3), SimpleNamespace(pk=7), copy.copy(row))
            with patch.object(pilot, 'private_directory', side_effect=lambda path: Path(path)), \
                 patch.object(pilot, 'check_runtime'), patch.object(pilot, 'models', return_value=types), \
                 patch.object(pilot, 'projection', side_effect=projection), \
                 patch.dict(sys.modules, {'django': SimpleNamespace(utils=SimpleNamespace(timezone=SimpleNamespace(now=lambda: 'fixture-revoked'))),
                                          'django.utils': SimpleNamespace(timezone=SimpleNamespace(now=lambda: 'fixture-revoked'))}):
                check(old)
                with self.assertRaises(ValueError):
                    pilot.run(dict(first, nonce='d'*32, action='reissue', previous_sha256=first_digest), root, 'create')
                receipt = pilot.run(revoke, root, 'create')
                self.assertEqual(pilot.run(revoke, root, 'observe'), receipt)
                self.assertEqual(receipt['enrollment_id'], 7)
                self.assertTrue(receipt['revoked'])
                with self.assertRaises(PermissionDenied):
                    check(old)
                with self.assertRaises(ValueError):
                    pilot.run(dict(reissue, predecessor_deployment_sha256='c'*64), root, 'create')
                active = pilot.run(reissue, root, 'create')
                self.assertEqual(pilot.run(reissue, root, 'observe'), active)
                self.assertEqual(active['configuration_id'], 3)
                self.assertEqual(active['enrollment_id'], 7)
                self.assertNotEqual(row.secret, old)
                self.assertIsNone(row.revoked_at)
                with self.assertRaises(PermissionDenied):
                    check(old)
                check(row.secret)
                with self.assertRaises(FileExistsError):
                    pilot.run(dict(reissue, nonce='e'*32), root, 'create')
                with self.assertRaises(ValueError):
                    pilot.run(revoke, root, 'observe')
                self.assertEqual(row.save.call_count, 2)
                successor_revoke = dict(reissue, nonce='1'*32, action='revoke',
                                        previous_sha256=pilot.validate(reissue)[0])
                del successor_revoke['predecessor_deployment_sha256']
                self.assertTrue(pilot.run(successor_revoke, root, 'create')['revoked'])
                self.assertEqual(pilot.run(successor_revoke, root, 'observe')['enrollment_id'], 7)

    @unittest.skipIf(os.name == 'nt', 'Production checkpoint permissions are Linux-specific')
    def test_durable_attempt_blocks_replay_and_observe_never_creates(self):
        # Root is private without unsafe /tmp ancestor in the production tree;
        # patch only the ancestor check for this disposable test location.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            request = self.request()
            digest, _ = pilot.validate(request)
            folder = root / digest
            folder.mkdir(mode=0o700)
            pilot.write_new(folder / 'request.json', request)
            envelope = pilot.seal(request, 'SYNTHETIC_CANARY_123', 3, 7)
            pilot.write_new(folder / 'sealed.json', envelope)
            from types import SimpleNamespace
            with patch.object(pilot, 'private_directory', side_effect=lambda p: Path(p)), \
                 patch.object(pilot, 'check_runtime'), patch.object(pilot, 'models') as models, \
                 patch.object(pilot, 'projection', return_value=(SimpleNamespace(pk=3), SimpleNamespace(pk=7), None)):
                with self.assertRaises(FileExistsError):
                    pilot.run(request, root, 'create')
                self.assertEqual(pilot.run(request, root, 'observe'), envelope)
                models.assert_not_called()
            self.assertEqual(os.stat(folder / 'sealed.json').st_mode & 0o777, 0o600)

    @unittest.skipIf(os.name == 'nt', 'Production no-follow/permissions are Linux-specific')
    def test_observe_rejects_wrong_persisted_request_and_never_creates(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            request = self.request()
            folder = root / pilot.validate(request)[0]
            folder.mkdir(mode=0o700)
            pilot.write_new(folder / 'request.json', dict(request, serial='OTHERDEVICE123'))
            with patch.object(pilot, 'private_directory', side_effect=lambda p: Path(p)), \
                 patch.object(pilot, 'check_runtime'), patch.object(pilot, 'models') as models:
                with self.assertRaises(ValueError):
                    pilot.run(request, root, 'observe')
                models.assert_not_called()


if __name__ == '__main__':
    unittest.main()
