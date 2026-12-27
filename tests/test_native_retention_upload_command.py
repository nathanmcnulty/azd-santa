"""Exercise one source upload submission and read-only recovery after a lost reply."""

import base64
from contextlib import ExitStack
import io
import json
import lzma
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
import zipfile

import test_private_arm_adapter as fixtures
import test_restore_tooling_bundle as tooling
import native_retention_upload_command as command
import native_retention_upload_guest as guest_program
from native_capture_record_command import CaptureRecordCommand
from retained_image_run_command import DONE, RECEIPT


@unittest.skipUnless(sys.platform == 'linux', 'Linux guest filesystem')
class GuestStagingTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.files = {name: f'# fixture {name}\n'.encode() for name in guest_program.PROGRAMS}
        digest = command.sha(command.blob.encoded({name: command.sha(data) for name, data in self.files.items()}))
        self.destination = root / ('native-upload-' + digest)
        parent = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, parent)
        # The production parent validator rejects world-writable ancestors such as /tmp.
        self.enterContext(patch.object(guest_program.blob, 'parent', return_value=(parent, self.destination.name)))

    def test_interruption_after_first_file_leaves_digest_available_for_retry(self):
        stage = guest_program.stage_program
        first = next(iter(self.files))

        def interrupt(folder, name, data, create):
            self.assertEqual(name, first)
            stage(folder, name, data, create)
            self.assertEqual(os.listdir(folder), [first])
            self.assertFalse(self.destination.exists())
            raise KeyboardInterrupt

        with patch.object(guest_program, 'stage_program', side_effect=interrupt):
            with self.assertRaises(KeyboardInterrupt):
                guest_program.stage_programs(self.destination, self.files, create=True)
        self.assertEqual(list(self.destination.parent.iterdir()), [])
        with self.assertRaises(FileNotFoundError):
            guest_program.stage_programs(self.destination, self.files, create=False)
        self.assertEqual(list(self.destination.parent.iterdir()), [])
        guest_program.stage_programs(self.destination, self.files, create=True)
        guest_program.stage_programs(self.destination, self.files, create=False)
        self.assertEqual({file.name: file.read_bytes() for file in self.destination.iterdir()}, self.files)
        self.assertEqual(list(self.destination.parent.iterdir()), [self.destination])

    def test_preexisting_extra_entry_blocks_bridge_and_is_preserved(self):
        guest_program.stage_programs(self.destination, self.files, create=True)
        entries = dict(self.files, **{'extra.txt': b'synthetic extra entry'})
        (self.destination / 'extra.txt').write_bytes(entries['extra.txt'])
        inode = self.destination.stat().st_ino

        resource_group = '/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/fixture'
        config = {'source': {
            'vm_id': resource_group + '/providers/Microsoft.Compute/virtualMachines/fixture',
            'instance_id': '22222222-2222-2222-2222-222222222222',
            'subnet_id': resource_group + '/providers/Microsoft.Network/virtualNetworks/fixture/subnets/fixture',
            'region': 'eastus',
        }, 'blob': {}, 'record': {}}
        raw = io.BytesIO()
        with zipfile.ZipFile(raw, 'w') as archive:
            for name, data in self.files.items():
                archive.writestr(name, data)
            archive.writestr('native_retention_upload_guest.py', b'# fixture')
            archive.writestr('selection.json', command.blob.encoded(config))

        with patch.object(guest_program.relay, 'ROOT', self.destination.parent), \
                patch.object(guest_program.blob, 'host_identity'), \
                patch.object(guest_program.subprocess, 'run') as bridge:
            for action in ('offer', 'observe'):
                with self.subTest(action=action), self.assertRaises(command.blob.RetentionRejected):
                    guest_program.dispatch(raw.getvalue(), command.blob.encoded({'action': action}))
            bridge.assert_not_called()
        self.assertEqual(self.destination.stat().st_ino, inode)
        self.assertEqual({file.name: file.read_bytes() for file in self.destination.iterdir()}, entries)

    def test_competing_writer_is_preserved_and_verified(self):
        publish = guest_program.publish_programs
        first = next(iter(self.files))
        for winner, rejection in (
                (self.files, None),
                (dict(self.files, **{first: b'other bytes'}), guest_program.blob.RetentionRejected),
                (dict(self.files, **{'extra.txt': b'extra'}), guest_program.blob.RetentionRejected),
                ({}, FileNotFoundError)):
            with self.subTest(winner=winner), TemporaryDirectory(dir=self.destination.parent) as folder:
                destination = Path(folder) / self.destination.name
                with ExitStack() as stack:
                    parent = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
                    stack.callback(os.close, parent)
                    stack.enter_context(patch.object(guest_program.blob, 'parent',
                                                     return_value=(parent, destination.name)))
                    winner_inode = None

                    def compete(parent, pending, leaf):
                        nonlocal winner_inode
                        with TemporaryDirectory(dir=destination.parent) as competing:
                            competing = Path(competing)
                            winner_inode = competing.stat().st_ino
                            for name, data in winner.items():
                                file = competing / name
                                file.touch(mode=0o600)
                                file.write_bytes(data)
                            publish(parent, competing.name, leaf)
                        publish(parent, pending, leaf)

                    with patch.object(guest_program, 'publish_programs', side_effect=compete) as race:
                        if rejection is None:
                            guest_program.stage_programs(destination, self.files, create=True)
                        else:
                            with self.assertRaises(rejection):
                                guest_program.stage_programs(destination, self.files, create=True)
                    race.assert_called_once()
                    self.assertEqual(destination.stat().st_ino, winner_inode)
                    self.assertEqual({file.name: file.read_bytes() for file in destination.iterdir()}, winner)
                    self.assertEqual(list(destination.parent.iterdir()), [destination])


class UploadCommandTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.CachedArmTests.setUpClass()
        tooling.BundleTests.setUpClass()

    def setUp(self):
        fixture = fixtures.CachedArmTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.fixture = fixture

    def create(self, cli, **kwargs):
        bundle = tooling.BundleTests
        return command.UploadCommand(self.fixture.selected, self.fixture.capture.record, bundle.raw,
                                     commit=bundle.commit, tooling_sha256=bundle.digest, cli=cli, **kwargs)

    def test_plan_selects_source_without_authentication_or_writes(self):
        cli = Mock(side_effect=AssertionError('unexpected CLI call'))
        plan = self.create(cli).preview()
        self.assertEqual(plan, self.create(cli).preview())
        self.assertFalse(plan['performs_mutation'])
        self.assertEqual(plan['permission'], 'c')
        self.assertEqual(plan['source']['instance_id'], self.fixture.selected.source.instance_id)
        cli.assert_not_called()

    def test_replacement_plan_requires_matching_original_journal(self):
        replacement = 'a' * 64
        cli = Mock(side_effect=AssertionError('unexpected CLI call'))
        original = self.create(cli)
        operation = self.create(cli, replace_unsubmitted_offer_sha256=replacement)
        self.assertEqual(operation.preview()['replace_unsubmitted_offer_sha256'], replacement)
        self.assertNotEqual(original.plan_sha256, operation.plan_sha256)
        with TemporaryDirectory() as folder, patch.object(operation, '_send', side_effect=RuntimeError) as send:
            root = Path(folder).resolve()
            with self.assertRaises(command.blob.RetentionRejected):
                operation.apply(root, operation.plan_sha256)
            self.assertEqual(list(root.iterdir()), [])
            send.assert_not_called()
            directory = original._directory(root, original.plan_sha256)
            directory.mkdir(mode=0o700)
            command.write_record(directory / 'intent.json', original.plan)
            command.write_record(directory / 'offer.json', {'offer_sha256': replacement})
            with self.assertRaises(command.blob.RetentionRejected):
                operation.apply(root, operation.plan_sha256)
            send.assert_called_once_with({'action': 'offer', 'replace_unsubmitted_offer_sha256': replacement})
            self.assertEqual(command.journal_read(directory / 'intent.json'), original.plan)
            self.assertEqual(command.journal_read(directory / 'offer.json'), {'offer_sha256': replacement})
            self.assertEqual(command.journal_read(operation._directory(root, operation.plan_sha256) / 'intent.json'),
                             operation.plan)
        cli.assert_not_called()

    def test_capture_record_read_writes_only_the_pin_bound_transfer_record(self):
        bundle = tooling.BundleTests
        selected = self.fixture.selected
        target = selected.source
        capture = self.fixture.capture
        maintenance = command.blob.encoded(dict(capture.maintenance, destination=
            '/var/lib/azd-santa-qualification/ciphertext-fixture'))
        request_sha256 = command.sha(maintenance)
        complete = dict(capture.record['complete'], maintenance_sha256=request_sha256)
        pins = {'request_sha256': request_sha256, 'ciphertext_sha256': complete['ciphertext_sha256'],
                'ciphertext_bytes': complete['ciphertext_bytes'], 'image_id': capture.record['image_id'],
                'source_bundle_sha256': capture.record['source_bundle_sha256']}
        received = []

        def cli(args, timeout):
            if args[:2] == ['account', 'show']:
                return {'id': selected.subscription, 'tenantId': selected.tenant,
                        'state': 'Enabled', 'environmentName': 'AzureCloud'}
            if args[:2] == ['vm', 'show']:
                return {'id': target.vm_id, 'vmId': target.instance_id, 'location': target.region}
            self.assertEqual(args[:3], ['vm', 'run-command', 'invoke'])
            self.assertEqual(args[3:7], ['--resource-group', target.vm_id.split('/')[4],
                                         '--name', 'vm-santa-lab'])
            script = Path(args[-1][1:]).read_text(encoding='ascii')
            raw = lzma.decompress(base64.b64decode(re.search("SANTA_IMAGE_ARCHIVE='([^']+)'", script)[1]))
            request = base64.b64decode(re.search("SANTA_NATIVE_UPLOAD_REQUEST='([^']+)'", script)[1])
            received.append(json.loads(request))
            nonce = re.search(DONE + r'([a-f0-9]{32})', script)[1]
            reply = guest_program.dispatch(raw, request)
            message = RECEIPT + command.blob.encoded(reply).decode('ascii') + '\n' + DONE + nonce
            return {'value': [{'code': 'ComponentStatus/StdOut/succeeded', 'message': message}]}

        def read_guest(path, maximum, *, private):
            self.assertTrue(private)
            if path.name == 'backup-request.json':
                return maintenance
            self.assertEqual(path.parent.name, 'ciphertext-fixture')
            self.assertEqual(path.name, 'complete.json')
            return command.blob.encoded(complete)

        def create(expected):
            return CaptureRecordCommand(selected, expected, bundle.raw, commit=bundle.commit,
                                        tooling_sha256=bundle.digest, cli=cli)

        operation = create(pins)
        self.assertFalse(operation.preview()['contacts_azure'])
        self.assertEqual(received, [])
        with TemporaryDirectory() as folder, \
                patch.object(command.blob, 'host_identity') as host, \
                patch.object(command.relay, 'read_file', side_effect=read_guest), \
                patch.object(command.relay, 'capture') as verify_capture, \
                patch.object(command.blob, 'parent', side_effect=AssertionError('guest staging attempted')):
            root = Path(folder).resolve()
            output = root / 'capture.json'
            bad = create(dict(pins, request_sha256='0' * 64))
            with self.assertRaises(command.blob.RetentionRejected):
                bad.read(output, bad.plan_sha256)
            self.assertFalse(output.exists())
            verify_capture.assert_not_called()
            result = operation.read(output, operation.plan_sha256)
            record = json.loads(output.read_bytes())
            self.assertEqual(record, dict(capture.record, complete=complete))
            self.assertEqual(result['capture_record_sha256'], command.sha(output.read_bytes()))
            verify_capture.assert_called_once_with('source', target, record)
            self.assertEqual(host.call_count, 2)
            with self.assertRaises(command.blob.RetentionRejected):
                operation.read(output, operation.plan_sha256)
            self.assertEqual(received, [{'action': 'read-record'}] * 2)

    @unittest.skipUnless(sys.platform == 'linux', 'Linux guest filesystem and shell')
    def test_lost_submit_reply_does_not_repeat_mint_or_launch(self):
        selected = self.fixture.selected
        target = selected.source
        received = []
        with TemporaryDirectory(dir=Path.home()) as folder:
            root = Path(folder)
            guest = root / 'guest'
            guest.mkdir(mode=0o700)

            def cli(args, timeout):
                if args[:2] == ['account', 'show']:
                    return {'id': selected.subscription, 'tenantId': selected.tenant,
                            'state': 'Enabled', 'environmentName': 'AzureCloud'}
                expected = ['--resource-group', target.vm_id.split('/')[4], '--name', 'vm-santa-lab',
                            '--subscription', selected.subscription]
                if args[:2] == ['vm', 'show']:
                    self.assertEqual(args[2:], expected)
                    return {'id': target.vm_id, 'vmId': target.instance_id, 'location': target.region}
                self.assertEqual(args[3:-1], [*expected, '--command-id', 'RunShellScript', '--scripts'])
                script = Path(args[-1][1:]).read_text(encoding='ascii')
                payload = re.search("SANTA_NATIVE_UPLOAD_REQUEST='([^']+)'", script)[1]
                request = json.loads(command.relay.decode(payload, maximum=4096))
                received.append(request['action'])
                self.assertNotIn('sig=', script)
                self.assertNotIn('sig=', json.dumps(request))
                shim = f"""
from pathlib import Path
relay.ROOT = Path({str(guest)!r})
relay.guest = lambda: relay.need(Path(relay.__file__).parent.parent == relay.ROOT)
relay.fresh = lambda target: '55555555-5555-4555-8555-555555555555'
relay.capture = lambda *args: {{'fixture': True}}
def launch(intent, digest):
    with (relay.ROOT / 'launch').open('x') as stream:
        stream.write(digest)
relay.launch = launch
relay.unit_state = lambda name: dict(LoadState='loaded', ActiveState='activating', SubState='start',
    Result='success', MainPID='123', ExecMainStatus='0', Job='job', ControlGroup='/system.slice/'+name)
"""
                script = script.replace("dir='/run'", f'dir={folder!r}').replace(
                    '            from native_retention_upload_guest import dispatch',
                    f"""            from types import SimpleNamespace
            import native_retention_upload_guest as job
            from subprocess import run
            # Use the test interpreter's crypto dependency and keep the bridge's isolation flags.
            job.subprocess = SimpleNamespace(
                run=lambda argv, **kwargs: run([{sys.executable!r}, *argv[1:]], **kwargs))
            job.relay.ROOT = Path({str(guest)!r})
            job.blob.host_identity = lambda target: job.blob.need(target.instance_id == {target.instance_id!r})
            job.BRIDGE = job.BRIDGE.replace('import blob_capability_relay as relay', 'import blob_capability_relay as relay\\n' + {shim!r})
            dispatch = job.dispatch""")
                reply = subprocess.run(['/bin/sh'], input=script, text=True, capture_output=True, timeout=20)
                self.assertEqual(reply.returncode, 0, reply.stderr)
                if request['action'] == 'submit':
                    raise TimeoutError('synthetic lost submit response')
                return {'value': [{'code': 'ComponentStatus/StdOut/succeeded', 'message': reply.stdout}]}

            operation = self.create(cli)
            arm = command.CachedArm(selected, self.fixture.capture.record, target, 'c',
                cli=self.fixture.protocol.cli, transport=self.fixture.protocol.transport)
            with patch.object(command, 'CachedArm', return_value=arm):
                for _ in range(2):
                    with self.assertRaises(command.blob.RetentionRejected):
                        operation.apply(root, operation.plan_sha256)
                self.assertEqual(received, ['offer', 'submit'])
                self.assertEqual(sum(method == 'POST' for method, _, _ in self.fixture.protocol.calls), 1)
                observed = operation.observe(root, operation.plan_sha256)
                self.assertEqual(observed['state'], 'in-progress')
                self.assertEqual(observed['intent_sha256'], (guest / 'launch').read_text())
                self.assertFalse(observed['independent_bytes_verified'])
                self.assertEqual(received, ['offer', 'submit', 'observe'])
                self.assertEqual(sum(method == 'POST' for method, _, _ in self.fixture.protocol.calls), 1)
