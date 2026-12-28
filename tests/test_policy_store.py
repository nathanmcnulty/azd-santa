"""Offline operator, storage and guest rehearsal. No Azure operations."""
import base64
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'experiments/server'))
import policy_control as control
import policy_store as store
import policy_setup as setup
import portable_policy as policy


class Storage(unittest.TestCase):
    def setUp(self):
        self.intent = dict(request=dict(source_commit='pin', operator_username='admin',
                                        hardware_uuid='hardware', serial='serial'), context_sha256='a'*64)
        self.key = os.urandom(32)
        self.settings = dict(full_sync_interval=600, batch_size=50, sync_incident_severity=0)
        self.name = '20261228T000000Z-' + 'a'*32 + '.santa'
        self.data = dict(scope=policy.scope(self.intent['request']), rules=[], settings=self.settings)

    def test_only_upload_changed_and_check_copies(self):
        objects = {}

        def transfer(account, name, data=None):
            if data:
                self.assertNotIn(name, objects)
                objects[name] = data
            return objects[name]

        def run(*args):
            return {'archive': base64.b64encode(policy.pack(self.data, self.key)).decode()}

        with tempfile.TemporaryDirectory() as d, patch.object(store.command.pilot, 'private_directory'), \
             patch.object(store.command, 'execute', run), patch.object(store, 'transfer', transfer):
            folder = Path(d)
            args = self.intent, self.key, 'testaccount', folder
            first = store.backup(*args)
            self.assertEqual(store.backup(*args)['action'], 'unchanged')
            self.assertEqual(len(objects), 1)
            self.settings['batch_size'] += 1
            second = store.backup(*args)
            self.assertNotEqual(first['name'], second['name'])
            self.assertEqual(len(objects), 2)
            saved = (folder / 'last.json').read_bytes()
            objects[second['name']] = b'corrupt'
            with self.assertRaises(ValueError):
                store.backup(*args)
            self.assertEqual((folder / 'last.json').read_bytes(), saved)

    def test_readback_failure_cannot_publish_success(self):
        with tempfile.TemporaryDirectory() as d, patch.object(store.command, 'execute', return_value={
                'archive': base64.b64encode(policy.pack(self.data, self.key)).decode()}), \
             patch.object(store, 'transfer', side_effect=[b'', b'truncated']):
            with self.assertRaises(ValueError):
                store.backup(self.intent, self.key, 'testaccount', Path(d))
            self.assertEqual(list(Path(d).iterdir()), [])

    def test_latest_walks_pages(self):
        page = '<EnumerationResults><Blobs><Blob><Name>{}</Name></Blob></Blobs><NextMarker>{}</NextMarker></EnumerationResults>'
        with patch.object(store, 'transfer', side_effect=[page.format(self.name, 'next').encode(),
                page.format(self.name.replace('28T','29T'), '').encode()]) as call:
            self.assertEqual(store.latest('testaccount'), self.name.replace('28T','29T'))
            self.assertEqual(call.call_args.kwargs['marker'], 'next')

    def test_storage_requests_are_bound_and_create_only(self):
        opener = MagicMock()
        token = MagicMock()
        token.__enter__.return_value.read.return_value = b'{"access_token":"synthetic"}'
        blob = MagicMock()
        blob.__enter__.return_value.status = 201
        blob.__enter__.return_value.read.return_value = b''
        opener.open.side_effect = [token, blob]
        with patch.object(store.urllib.request, 'build_opener', return_value=opener):
            with self.assertRaises(ValueError):
                store.transfer('unrelated.invalid', self.name)
            with self.assertRaises(ValueError):
                store.transfer('testaccount', '../bad')
            store.transfer('testaccount', self.name, policy.pack(self.data, self.key))
            auth, upload = [c.args[0] for c in opener.open.call_args_list]
            self.assertEqual(auth.full_url, store.IMDS)
            self.assertEqual(upload.full_url, 'https://testaccount.blob.core.windows.net/santa-policy/'+self.name)
            self.assertEqual(upload.get_header('If-none-match'), '*')
            self.assertEqual(upload.get_method(), 'PUT')

    def test_encrypted_key_handoff_and_context(self):
        with tempfile.TemporaryDirectory() as folder:
            def send(payload, operator):
                ctx = setup.label(self.intent, 'testaccount', self.name)
                program = control.program(payload)
                self.assertNotIn(base64.b64encode(self.key).decode(), program)
                subprocess.run(['sh', '-n'], input=program, text=True, check=True)
                if payload['action'] == 'recipient':
                    return setup.recipient(ctx)
                self.assertEqual(setup.receive(payload, ctx), self.key)
                with self.assertRaises(FileNotFoundError):
                    setup.receive(payload, ctx)
                return dict(action='restored', timer='hourly', name=self.name)

            with patch.object(control, 'send', send), patch.object(setup, 'KEY_ROOT', Path(folder)), \
                 patch.object(setup, 'OWNER', os.getuid()):
                self.assertEqual(control.handoff(self.intent, 'testaccount', self.name, self.key, 'operator')['action'],
                                 'restored')

    def test_refuse_invalid_recovery_before_import(self):
        archive = policy.pack(self.data, self.key)
        with patch.object(store.command, 'attest'), patch.object(store, 'transfer', return_value=archive), \
             patch.object(store.command, 'execute') as run:
            with self.assertRaises(Exception):
                store.recover(self.intent, os.urandom(32), 'testaccount', self.name, True)
            store.recover(self.intent, self.key, 'testaccount', self.name, False)
            run.assert_not_called()
            run.return_value = {'restored_rules': 0}
            store.recover(self.intent, self.key, 'testaccount', self.name, True)
            self.assertEqual(run.call_count, 1)
