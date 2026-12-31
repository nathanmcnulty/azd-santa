"""Offline crypto and irreversible-boundary tests; no Django/cloud side effects."""
import base64
from datetime import datetime
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from unittest.mock import MagicMock
from types import SimpleNamespace
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'experiments/server'))
import pilot_enrollment as pilot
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

    def test_remote_operator_requires_bound_evidence_even_with_local_factors(self):
        request = self.request()
        policy, users, totp, webauthn = (MagicMock() for _ in range(4))
        user = users.objects.get.return_value
        user.is_remote = True
        user.last_login = True
        totp.objects.filter.return_value.exists.return_value = True
        modules = {'django.conf': SimpleNamespace(settings=SimpleNamespace(DEBUG=False)),
                   'base.deployment': SimpleNamespace(version=pilot.SOURCE),
                   'zentral.conf': SimpleNamespace(api_base_url=lambda: request['origin']),
                   'azd_santa_admission': MagicMock(), 'azd_santa_operator': policy}
        with patch.dict(sys.modules, modules), patch.object(pilot, 'models', return_value=(None, users, totp, webauthn)):
            policy.entra_enrollment_evidence.return_value = False
            with self.assertRaises(ValueError):
                pilot.check_runtime(request)
            policy.entra_enrollment_evidence.assert_called_once_with(user, request['origin'])
            policy.entra_enrollment_evidence.return_value = True
            pilot.check_runtime(request)
            totp.objects.filter.assert_not_called()
            policy.entra_enrollment_evidence.reset_mock()
            user.is_remote = False
            pilot.check_runtime(request)
            policy.entra_enrollment_evidence.assert_not_called()
            totp.objects.filter.assert_called_once_with(user=user)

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

    def test_observed_utc_requires_known_timezone(self):
        stamp = datetime(2026, 1, 1, microsecond=123456)
        settings = SimpleNamespace(USE_TZ=False, TIME_ZONE='UTC')
        with patch.dict(sys.modules, {'django.conf': SimpleNamespace(settings=settings)}):
            self.assertEqual(pilot.observed_utc(stamp), '2026-01-01T00:00:00.123456Z')
            settings.USE_TZ = None
            with self.assertRaises(ValueError):
                pilot.observed_utc(stamp)
            settings.USE_TZ = True
            with self.assertRaises(ValueError):
                pilot.observed_utc(stamp)
            settings.USE_TZ, settings.TIME_ZONE = False, 'America/New_York'
            with self.assertRaises(ValueError):
                pilot.observed_utc(stamp)

    def test_status_rejects_unknown_server_before_reading_observations(self):
        settings = SimpleNamespace(DEBUG=False, USE_TZ=False, TIME_ZONE='UTC')
        modules = {'django.conf': SimpleNamespace(settings=settings),
                   'base.deployment': SimpleNamespace(version='unknown'),
                   'zentral.conf': SimpleNamespace(api_base_url=lambda: self.request()['origin']),
                   'azd_santa_admission': MagicMock(), 'azd_santa_operator': MagicMock()}
        with patch.dict(sys.modules, modules), patch.object(pilot, 'private_directory'), \
             patch.object(pilot, 'read_private') as read, patch.object(pilot, 'models') as models:
            with self.assertRaises(ValueError):
                pilot.run(self.request(), '/unused', 'status')
            read.assert_not_called()
            models.assert_not_called()

    def test_create_and_observe_still_require_zero_rules(self):
        request = self.request()
        types = [MagicMock() for _ in range(10)]
        _, _, _, _, mbu, _, config, _, machine, rule = types
        config.MONITOR_MODE = 1
        config.objects.get.return_value = SimpleNamespace(
            client_mode=1, get_local_config=lambda: {'ClientMode': 1},
            client_certificate_auth=False, allowed_path_regex='', blocked_path_regex='')
        for model in (config, mbu, machine):
            model.objects.filter.return_value.exists.return_value = False
        rule.objects.filter.return_value.exists.return_value = True
        with patch.object(pilot, 'models', return_value=types), patch.object(pilot, 'private_directory'), \
             patch.object(pilot, 'check_runtime'), patch.object(pilot, 'write_new'), patch.object(pilot, 'seal'), \
             patch.object(pilot, 'sync_directory'), patch.object(pilot, 'read_private', return_value=request):
            for operation in ('create', 'observe'):
                with self.subTest(operation=operation), self.assertRaises(ValueError):
                    with tempfile.TemporaryDirectory() as directory:
                        pilot.run(request, Path(directory) / 'pilot', operation)
                rule.objects.filter.assert_called_once_with(configuration=config.objects.get.return_value)
                rule.objects.filter.reset_mock()

    def test_status_ignores_rules_but_checks_monitor_and_machine_identity(self):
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
        values = machine.objects.filter.return_value.values
        values.return_value = [{'serial_number': request['serial'],
                                'hardware_uuid': uuid.UUID(request['hardware_uuid'])}]
        with patch.object(pilot, 'models', return_value=types):
            rule.objects.filter.return_value.exists.return_value = False
            self.assertEqual(pilot.projection(request)[0].pk, 3)
            rule.objects.filter.reset_mock()
            rule.objects.filter.return_value.exists.return_value = True
            row = dict(values.return_value[0], client_mode=1, sync_session='PRIVATE_SESSION',
                       last_preflight_at=datetime.fromisoformat('2026-01-01T03:00:00+03:00'),
                       last_postflight_at=datetime.fromisoformat('2026-01-01T00:01:00+00:00'))
            digest, _ = pilot.validate(request)
            sealed = pilot.seal(request, 'SYNTHETIC_CANARY_123', 3, 7)
            with patch.object(pilot, 'private_directory', side_effect=Path), patch.object(pilot, 'check_runtime'), \
                 patch.object(pilot, 'read_private', side_effect=lambda p: sealed if p.name == 'sealed.json' else request), \
                 patch.object(pilot, 'write_new') as write:
                values.return_value = []
                expected = dict(scope='azd-santa-pilot-status-v1', context_sha256=digest,
                                session_active=False, preflight_utc=None, postflight_utc=None)
                self.assertEqual(pilot.run(request, '/unused', 'status'), expected)
                values.return_value = [row]
                self.assertEqual(pilot.run(request, '/unused', 'status'),
                                 dict(expected, session_active=True, preflight_utc='2026-01-01T00:00:00.000000Z',
                                      postflight_utc='2026-01-01T00:01:00.000000Z'))
                settings = SimpleNamespace(USE_TZ=False, TIME_ZONE='UTC')
                values.return_value = [dict(row, sync_session=None,
                                            last_preflight_at=datetime(2026, 1, 1, 12, 30, 0, 123456),
                                            last_postflight_at=datetime(2026, 1, 1, 12, 31, 0, 654321))]
                with patch.dict(sys.modules, {'django.conf': SimpleNamespace(settings=settings)}):
                    self.assertEqual(pilot.run(request, '/unused', 'status'),
                                     dict(expected, preflight_utc='2026-01-01T12:30:00.123456Z',
                                          postflight_utc='2026-01-01T12:31:00.654321Z'))
                rule.objects.filter.assert_not_called()
                for rows in ([row, row], [dict(row, client_mode=2)], [dict(row, hardware_uuid=uuid.uuid4())]):
                    values.return_value = rows
                    with self.assertRaises(ValueError):
                        pilot.run(request, '/unused', 'status')
                write.assert_not_called()
                enrollment.objects.create.assert_not_called()
            values.return_value = [{'serial_number': 'OTHERDEVICE123',
                                    'hardware_uuid': uuid.UUID(request['hardware_uuid'])}]
            with self.assertRaises(ValueError):
                pilot.projection(request, status=True)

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
                    with tempfile.TemporaryDirectory() as directory:
                        pilot.run(self.request(), Path(directory) / 'pilot', 'create')
                config.objects.create.assert_not_called()
                mbu.objects.create.assert_not_called()
                secret.objects.create.assert_not_called()
                enrollment.objects.create.assert_not_called()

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
                with self.assertRaises(FileExistsError):
                    pilot.run(dict(request, nonce='c' * 32), root, 'create')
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
