"""Exercise independent retained image readback using private synthetic files."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from test_retained_image_archive import fixture
from test_retained_image_blob import target
import retained_image_export as export
from retained_image_key_handoff import Handoff
import retained_image_load as loader
import retained_image_readback as readback
import restore_tooling_bundle as tooling


def sha(data):
    return hashlib.sha256(data).hexdigest()


@unittest.skipUnless(sys.platform == 'linux', 'Linux private staging contract')
class ReadbackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        cls.public = cls.key.public_key().public_bytes(serialization.Encoding.DER,
                                                       serialization.PublicFormat.SubjectPublicKeyInfo)

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name)
        self.tar, self.image_id = fixture(oci=True, manifest_id=True)
        inventory = {'scope': 'azd-santa-retention-image-inventory-v1', 'platform': 'linux/amd64',
                     'images': {'core': {'id': self.image_id}}}
        self.inventory_sha256 = sha(export.encoded(inventory))

        @contextmanager
        def source(image_id, deadline):
            yield iter((self.tar,))

        with patch.object(export, 'docker_archive', source):
            self.result = export.export_image(self.home / 'export', inventory, 'core', self.public,
                inventory_sha256=self.inventory_sha256, recipient_sha256=sha(self.public))
        self.source = self.home / 'export' / 'image.sealed'

    def verify(self, **overrides):
        raw = export.encoded(self.result)
        options = dict(completion_sha256=sha(raw), inventory_sha256=self.inventory_sha256,
                       image_name='core', image_id=self.image_id)
        options.update(overrides)
        return readback.open_verified_image(self.source, raw, self.key, self.home, **options)

    def test_yields_exact_verified_bytes_from_anonymous_file_and_closes_it(self):
        with self.verify() as (archive, result):
            self.assertEqual(os.fstat(archive.fileno()).st_nlink, 0)
            self.assertFalse(archive.writable())
            self.assertEqual(archive.read(), self.tar)
            self.assertEqual(result['archive_sha256'], sha(self.tar))
            self.assertEqual(result['inventory_sha256'], self.inventory_sha256)
            self.assertFalse(result['image_loaded'])
        self.assertTrue(archive.closed)
        self.assertEqual(set(self.home.iterdir()), {self.home / 'export'})

    def test_staged_tooling_verifies_synthetic_image_without_docker(self):
        repo = Path(__file__).resolve().parents[1]
        commit = subprocess.check_output(['git', '-C', str(repo), 'rev-parse', 'HEAD'],
                                         timeout=15).decode('ascii').strip()
        bundle = tooling.build(repo, commit, version=27)
        with TemporaryDirectory(dir=Path.home()) as temporary:
            receiver = Path(temporary)
            destination = receiver / 'tooling'
            tooling.stage(bundle, destination, commit=commit, bundle_sha256=tooling.sha(bundle))
            completion = receiver / 'completion.json'
            recipient = receiver / 'recipient.der'
            ciphertext = receiver / 'image.sealed'
            raw_completion = export.encoded(self.result)
            for path, data in (
                (completion, raw_completion),
                (recipient, self.key.private_bytes(serialization.Encoding.DER,
                                                   serialization.PrivateFormat.PKCS8,
                                                   serialization.NoEncryption())),
                (ciphertext, self.source.read_bytes()),
            ):
                path.write_bytes(data)
                path.chmod(0o600)
            staging = receiver / 'staging'
            staging.mkdir(mode=0o700)
            script = destination / tooling.SERVER / 'retained_image_load.py'
            command = [
                sys.executable, '-E', '-s', '-B', str(script), 'verify',
                '--ciphertext', str(ciphertext), '--completion', str(completion),
                '--completion-sha256', sha(raw_completion), '--recipient-key', str(recipient),
                '--image', 'core', '--image-id', self.image_id, '--staging', str(staging),
            ]

            def verify(inventory_pin):
                return subprocess.run([*command, '--inventory-sha256', inventory_pin], cwd=receiver,
                                      capture_output=True, timeout=20)

            verified = verify(self.inventory_sha256)
            self.assertEqual(verified.returncode, 0, verified.stderr.decode())
            receipt = json.loads(verified.stdout)
            self.assertEqual(receipt['state'], 'verified')
            self.assertEqual(receipt['image_id'], self.image_id)
            self.assertEqual(receipt['inventory_sha256'], self.inventory_sha256)
            self.assertEqual(receipt['archive_sha256'], sha(self.tar))
            self.assertEqual(receipt['ciphertext_sha256'], self.result['ciphertext_sha256'])
            self.assertFalse(receipt['image_loaded'])
            self.assertFalse(receipt['restore_accepted'])
            rejected = verify('0' * 64)
            self.assertEqual(rejected.returncode, 1)
            self.assertEqual(rejected.stdout, b'')
            self.assertIn(b'Santa retained image operation failed or is unknown', rejected.stderr)
            self.assertEqual(list(staging.iterdir()), [])

    def test_external_pins_and_inventory_selection_are_required(self):
        for options in (dict(completion_sha256='0' * 64), dict(image_id='sha256:' + '0' * 64),
                        dict(inventory_sha256='0' * 64), dict(image_name='postgres')):
            with self.subTest(options=options), self.assertRaises(readback.ReadbackRejected), self.verify(**options):
                self.fail('Unexpected plaintext release')

    def test_bad_gcm_tag_never_creates_plaintext_staging_even_with_matching_hash(self):
        ciphertext = self.source.read_bytes()
        corrupted = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
        self.source.write_bytes(corrupted)
        self.result['ciphertext_sha256'] = sha(corrupted)
        with patch.object(readback, 'TemporaryFile') as stage:
            with self.assertRaises(readback.ReadbackRejected), self.verify():
                self.fail('Unexpected plaintext release')
            stage.assert_not_called()

    def test_refuses_extra_link_and_truncated_ciphertext(self):
        linked = self.home / 'duplicate'
        os.link(self.source, linked)
        with self.assertRaises(readback.ReadbackRejected), self.verify():
            self.fail('Unexpected plaintext release')
        linked.unlink()
        self.source.write_bytes(self.source.read_bytes()[:-1])
        with self.assertRaises(readback.ReadbackRejected), self.verify():
            self.fail('Unexpected plaintext release')

    def test_rejects_source_changed_after_decryption(self):
        decrypt = readback.decrypt_staging

        def changed(*args):
            decrypt(*args)
            self.source.chmod(0o400)

        with patch.object(readback, 'decrypt_staging', changed):
            with self.assertRaises(readback.ReadbackRejected), self.verify():
                self.fail('Unexpected plaintext release')

    def test_missing_docker_cli_preserves_consumed_handoff_and_stops_before_load(self):
        with TemporaryDirectory(dir=Path.home()) as temporary, socket.socket(socket.AF_UNIX) as endpoint:
            root = Path(temporary)
            source = root / 'image.sealed'
            source.write_bytes(self.source.read_bytes())
            source.chmod(0o600)
            path = root / 'docker.sock'
            endpoint.bind(str(path))
            raw = export.encoded(self.result)
            boot_id = '33333333-3333-4333-8333-333333333333'
            handoff = Handoff(target('receiver'), raw, completion_sha256=sha(raw),
                inventory_sha256=self.inventory_sha256, recipient_sha256=sha(self.public),
                image_name='core', image_id=self.image_id, boot_id=boot_id)
            offer = handoff.offer(source, root, _boot=lambda _: boot_id)
            envelope = handoff.seal(offer, sha(offer), self.key)
            attempt = root / 'attempt'

            def load(destination):
                return handoff.load(source, root, sha(offer), envelope, sha(envelope),
                    socket=path, staging=root, attempt=destination, _boot=lambda _: boot_id)

            missing = FileNotFoundError(2, 'private detail', '/usr/bin/docker')
            with patch.object(loader.subprocess, 'run', side_effect=missing) as run:
                with self.assertRaises(loader.blob.RetentionRejected) as failure:
                    load(attempt)
                self.assertEqual(str(failure.exception),
                                 'Docker CLI unavailable at /usr/bin/docker. Preserve the attempt journal.')
                with self.assertRaises(loader.blob.RetentionRejected):
                    load(root / 'replay')
                run.assert_called_once()
                self.assertEqual(run.call_args.args[0][:5],
                                 ['/usr/bin/docker', '--host', 'unix://' + str(path), 'container', 'ls'])
            self.assertFalse((root / 'replay').exists())
            intent = json.loads((attempt / 'intent.json').read_bytes())
            self.assertEqual(intent['state'], 'load-uncertain')
            self.assertFalse(intent['image_loaded'])
            self.assertFalse((attempt / 'outcome.json').exists())
            self.assertEqual(json.loads((attempt / 'failure.json').read_bytes()),
                             dict(scope=loader.SCOPE, phase='idle-before', reason='docker-cli-unavailable'))

    def test_other_missing_file_and_vanished_socket_are_not_missing_cli(self):
        path = self.home / 'docker.sock'
        with socket.socket(socket.AF_UNIX) as endpoint:
            endpoint.bind(str(path))
            docker = loader.RecoveryDocker(path)
            missing = FileNotFoundError(2, 'missing file', '/other')
            with patch.object(loader.subprocess, 'run', side_effect=missing) as run:
                with self.assertRaises(FileNotFoundError):
                    docker.require_idle(loader.time.monotonic() + 60)
                path.unlink()
                with self.assertRaises(FileNotFoundError):
                    docker.require_idle(loader.time.monotonic() + 60)
                run.assert_called_once()

    def test_load_transport_failure_keeps_intent_and_blocks_replay(self):
        with TemporaryDirectory(dir=Path.home()) as temporary:
            attempt = Path(temporary) / 'attempt'
            raw = export.encoded(self.result)
            pins = dict(completion_sha256=sha(raw), inventory_sha256=self.inventory_sha256,
                        image_name='core', image_id=self.image_id, socket='/fixture.sock', attempt=attempt)
            with patch.object(loader, 'RecoveryDocker') as docker:
                daemon = docker.return_value
                daemon.path = Path('/fixture.sock')
                daemon.identity = (10, 11)
                daemon.run.side_effect = TimeoutError('synthetic missing load reply')
                with self.assertRaises(TimeoutError):
                    loader.verify_or_load(self.source, raw, self.key, self.home, **pins)
                self.assertEqual(json.loads((attempt / 'intent.json').read_bytes())['state'], 'load-uncertain')
                self.assertFalse((attempt / 'outcome.json').exists())
                self.assertEqual(json.loads((attempt / 'failure.json').read_bytes()),
                                 dict(scope=loader.SCOPE, phase='image-load', reason='deadline'))
                with self.assertRaises(FileExistsError):
                    loader.verify_or_load(self.source, raw, self.key, self.home, **pins)
                daemon.run.assert_called_once()
                daemon.confirm_image.assert_not_called()

    def assert_load_deadline(self, *, before_dispatch):
        with TemporaryDirectory(dir=Path.home()) as temporary, socket.socket(socket.AF_UNIX) as endpoint:
            attempt = Path(temporary) / 'attempt'
            socket_path = self.home / 'docker.sock'
            endpoint.bind(str(socket_path))
            raw = export.encoded(self.result)
            clock = SimpleNamespace(now=100, monotonic=lambda: clock.now)

            @contextmanager
            def verified(*args, **kwargs):
                with readback.open_verified_image(*args, **kwargs) as image:
                    if before_dispatch:
                        clock.now = 101
                    with patch.object(readback, 'time', clock):
                        yield image

            def run(command, **kwargs):
                arguments = command[3:]
                if arguments[:2] == ['container', 'ls']:
                    return subprocess.CompletedProcess(command, 0, stdout=b'')
                if arguments[0] == 'info':
                    return subprocess.CompletedProcess(
                        command, 0, stdout=b'[["driver-type", "io.containerd.snapshotter.v1"]]')
                self.assertEqual(arguments, ['image', 'load', '--quiet', '--platform', 'linux/amd64'])
                clock.now = 101
                return subprocess.CompletedProcess(command, 0)

            with patch.object(loader, 'time', clock), \
                    patch.object(loader, 'open_verified_image', verified), \
                    patch.object(loader.subprocess, 'run', side_effect=run) as docker:
                with self.assertRaises(TimeoutError):
                    loader.verify_or_load(self.source, raw, self.key, self.home, completion_sha256=sha(raw),
                        inventory_sha256=self.inventory_sha256, image_name='core', image_id=self.image_id,
                        socket=socket_path, attempt=attempt, seconds=1)
            calls = [call.args[0][3:5] for call in docker.call_args_list]
            self.assertEqual(calls, [] if before_dispatch else
                             [['container', 'ls'], ['info', '--format'], ['image', 'load']])
            phase = 'idle-before' if before_dispatch else 'image-load'
            self.assertEqual(json.loads((attempt / 'failure.json').read_bytes()),
                             dict(scope=loader.SCOPE, phase=phase, reason='deadline'))
            intent = json.loads((attempt / 'intent.json').read_bytes())
            self.assertEqual(intent['state'], 'load-uncertain')
            self.assertEqual(intent['image_id'], self.image_id)
            self.assertFalse(intent['image_loaded'])
            self.assertFalse((attempt / 'outcome.json').exists())

    def test_load_deadline_before_docker_dispatch(self):
        self.assert_load_deadline(before_dispatch=True)

    def test_load_deadline_after_docker_command(self):
        self.assert_load_deadline(before_dispatch=False)

    def test_load_records_allowlisted_docker_failure_without_raw_output(self):
        with TemporaryDirectory(dir=Path.home()) as temporary:
            attempt = Path(temporary) / 'attempt'
            raw = export.encoded(self.result)
            with patch.object(loader, 'RecoveryDocker') as docker:
                daemon = docker.return_value
                daemon.path = Path('/fixture.sock')
                daemon.identity = (10, 11)
                daemon.run.side_effect = loader.DockerCommandRejected(
                    1, b'Error processing tar file: /private/staging/unknown')
                with self.assertRaises(loader.DockerCommandRejected):
                    loader.verify_or_load(self.source, raw, self.key, self.home, completion_sha256=sha(raw),
                        inventory_sha256=self.inventory_sha256, image_name='core', image_id=self.image_id,
                        socket='/fixture.sock', attempt=attempt)
                failure = (attempt / 'failure.json').read_bytes()
                self.assertEqual(json.loads(failure), dict(scope=loader.SCOPE, phase='image-load',
                                                          reason='tar-processing', exit_code=1))
                self.assertNotIn(b'/private/', failure)
                self.assertFalse((attempt / 'outcome.json').exists())

    def test_recovery_daemon_rejects_socket_replacement(self):
        path = self.home / 'docker.sock'
        with socket.socket(socket.AF_UNIX) as original, socket.socket(socket.AF_UNIX) as replacement:
            original.bind(str(path))
            daemon = loader.RecoveryDocker(path)
            daemon.assert_current()
            path.rename(self.home / 'original.sock')
            replacement.bind(str(path))
            with self.assertRaises(readback.ReadbackRejected):
                daemon.assert_current()

    def test_manifest_id_requires_compatible_store_before_loading(self):
        with TemporaryDirectory(dir=Path.home()) as temporary:
            attempt = Path(temporary) / 'attempt'
            raw = export.encoded(self.result)
            with patch.object(loader, 'RecoveryDocker') as docker:
                daemon = docker.return_value
                daemon.path = Path('/fixture.sock')
                daemon.identity = (10, 11)
                daemon.require_manifest_ids.side_effect = loader.IncompatibleImageStore()
                with self.assertRaises(loader.IncompatibleImageStore):
                    loader.verify_or_load(self.source, raw, self.key, self.home, completion_sha256=sha(raw),
                        inventory_sha256=self.inventory_sha256, image_name='core', image_id=self.image_id,
                        socket='/fixture.sock', attempt=attempt)
                daemon.run.assert_not_called()
                self.assertEqual(json.loads((attempt / 'failure.json').read_bytes()),
                                 dict(scope=loader.SCOPE, phase='image-store', reason='containerd-image-store-required'))
