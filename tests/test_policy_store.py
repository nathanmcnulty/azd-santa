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

    def test_restore_checks_the_current_vm_even_after_multiple_replacements(self):
        group = dict(tags={'azd-santa-policy': 'original'}, location='westus2')
        subnet = ('/subscriptions/sub/resourcegroups/rg-azd-santa-vm-second/'
                  'providers/microsoft.network/virtualnetworks/vnet-santa-lab/subnets/host')
        storage = dict(group, allowSharedKeyAccess=False, allowBlobPublicAccess=False,
                       networkRuleSet=dict(defaultAction='Deny', ipRules=[], bypass='None',
                                           virtualNetworkRules=[dict(id=subnet)]))
        with patch.object(control, 'az', side_effect=[True, group, storage, True,
                                                     True, group, storage, False]) as read:
            with self.assertRaises(ValueError):
                control.check_store('sub', 'original', dict(account='backup'))
            read.assert_called_with('sub', 'group', 'exists', '-n', 'rg-azd-santa-vm-second')
            control.check_store('sub', 'original', dict(account='backup'))

    def test_backup_identity_can_coexist_only_with_the_lab_operator_identity(self):
        b = dict(SubscriptionId='sub', TenantId='tenant', ResourceGroup='rg-azd-santa-vm-lab',
                 VmName='vm-santa-lab', VmId='/vm', VmInstanceId='instance', EnvironmentName='lab')
        selected = dict(id='sub', tenantId='tenant', environmentName='AzureCloud', state='Enabled',
                        user=dict(name='admin', type='user'))
        identity = dict(type='SystemAssigned', principalId='11111111-1111-4111-8111-111111111111')
        vm = dict(id='/vm', vmId='instance', location='westus2', identity=identity,
                  tags={'azd-env-name': 'lab', 'azd-solution': 'azd-santa'})
        with patch.object(control, 'az', side_effect=[selected, vm] * 3):
            control.verify(b, 'admin')
            identity.update(type='SystemAssigned, UserAssigned', userAssignedIdentities={
                '/subscriptions/sub/resourceGroups/rg-azd-santa-vm-lab/providers/'
                'Microsoft.ManagedIdentity/userAssignedIdentities/id-santa-operator': {}})
            control.verify(b, 'admin')
            identity['userAssignedIdentities']['/foreign'] = {}
            with self.assertRaises(ValueError):
                control.verify(b, 'admin')

    def test_only_upload_changed_and_check_copies(self):
        objects = {}

        def transfer(account, name, data=None, **kwargs):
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
            self.assertLess(first['name'][:16], second['name'][:16])
            self.assertEqual(len(objects), 2)
            saved = (folder / 'last.json').read_bytes()
            with patch.object(store, 'transfer', side_effect=store.urllib.error.HTTPError(
                    'test', 403, 'denied', {}, None)):
                with self.assertRaises(store.urllib.error.HTTPError):
                    store.backup(*args)
            self.assertEqual((folder / 'last.json').read_bytes(), saved)
            objects[second['name']] = b'corrupt'
            repaired = store.backup(*args)
            self.assertTrue(repaired['replaced_invalid_copy'])
            self.assertEqual(objects[second['name']], b'corrupt')
            self.assertEqual(store.backup(*args)['name'], repaired['name'])
            del objects[repaired['name']]
            def missing(account, name, data=None):
                if data is None and name not in objects:
                    raise store.urllib.error.HTTPError('test', 404, 'missing', {'x-ms-error-code': 'BlobNotFound'}, None)
                return transfer(account, name, data)
            with patch.object(store, 'transfer', missing):
                self.assertTrue(store.backup(*args)['replaced_invalid_copy'])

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

    def test_new_guest_and_replacement_share_only_recovery_material(self):
        import contextlib
        import json
        archives = {}

        def transfer(account, name, data=None, **kwargs):
            if name is None:
                return ('<EnumerationResults><Blobs>' + ''.join(
                    '<Blob><Name>'+n+'</Name></Blob>' for n in archives) +
                        '</Blobs></EnumerationResults>').encode()
            if data is not None:
                archives[name] = data
            return archives[name]

        def worker(intent, key, archive):
            if archive is None:
                return {'archive': base64.b64encode(policy.pack(self.data, key)).decode()}
            self.assertEqual(policy.unpack(archive, key, self.data['scope']), self.data)
            return {'restored_rules': 0}

        with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as stack:
            root = Path(d)
            stack.enter_context(patch.object(setup, 'KEY_ROOT', root))
            stack.enter_context(patch.object(setup, 'OWNER', os.getuid()))
            stack.enter_context(patch.object(setup.os, 'geteuid', return_value=0))
            stack.enter_context(patch.object(store.command.pilot, 'private_directory', side_effect=Path))
            stack.enter_context(patch.object(store.command, 'attest'))
            stack.enter_context(patch.object(store.command, 'execute', side_effect=worker))
            stack.enter_context(patch.object(store, 'transfer', side_effect=transfer))
            stack.enter_context(patch.object(control, 'send', side_effect=lambda data, user: setup.run(data)))
            stack.enter_context(patch.object(setup.subprocess, 'run'))
            for folder, name in [('source', None), ('replacement', 'latest')]:
                with patch.object(setup, 'ROOT', root/folder), patch.object(setup, 'UNIT', root/('timer-'+folder)):
                    intent = dict(self.intent, context_sha256=policy.hashlib.sha256(folder.encode()).hexdigest())
                    result = control.handoff(intent, 'testaccount', name, self.key, 'user')
                    self.assertEqual(result['timer'], 'hourly')
                    self.assertEqual(result['action'], 'restored' if name else 'backed-up')
                    self.assertEqual((root/folder/'recovery.key').read_bytes(), self.key)
                    self.assertEqual(json.loads((root/folder/'export.mobileconfig.intent.json').read_bytes()), intent)
                    self.assertEqual((root/('timer-'+folder+'.timer')).read_text(), setup.TIMER)
                    self.assertEqual(len(archives), 2 if name else 1)
                    if not name:
                        def backup(key):
                            return control.handoff(intent, 'testaccount', 'backup-now', key, 'user')

                        with self.assertRaises(ValueError):
                            backup(os.urandom(32))
                        self.assertEqual(backup(self.key)['action'], 'unchanged')
                        self.assertEqual(len(archives), 1)
                        self.data['settings']['batch_size'] = 75
                        result = backup(self.key)
                        self.assertEqual(result['action'], 'backed-up')
                        self.assertEqual(result['bytes'], len(archives[result['name']]))
                        self.assertEqual(len(archives), 2)
                        with self.assertRaises(ValueError):
                            control.handoff(intent, 'otherstore', 'backup-now', self.key, 'user')
