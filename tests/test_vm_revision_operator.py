"""Operator input derivation, chronological journals and bounded guest transport."""
import base64
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import test_vm_revision_maintenance as fixtures
import vm_revision_operator as operator


class RevisionOperator(unittest.TestCase):
    def test_successive_generation_requires_observed_prior_direction_and_retains_its_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            vm = Path(temporary) / '11111111-1111-4111-8111-111111111111'
            first, second = vm / ('a'*64), vm / ('b'*64)
            first.mkdir(parents=True)
            second.mkdir()
            prior = operator.swap_intent(first, {'vm_instance_id': vm.name}, 'upgrade')
            operator.append(prior, {'target': 'candidate', 'vm_instance_id': vm.name})
            raw = prior.read_bytes()
            with self.assertRaisesRegex(ValueError, 'unresolved'):
                operator.require_settled(second)
            operator.mark_observed(prior, {'intent_target_observed': False})
            with self.assertRaisesRegex(ValueError, 'unresolved'):
                operator.require_settled(second)
            operator.mark_observed(prior, {'intent_target_observed': True, 'attached': 'candidate'})
            operator.require_settled(second)
            self.assertEqual(prior.read_bytes(), raw)
            self.assertTrue(prior.with_suffix('.observed.json').is_file())

    def test_separate_operator_process_cannot_enter_before_intent_is_durable(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            args = [sys.executable, str(Path(operator.__file__)), '--journal', str(root),
                    'disk-plan', '11111111-1111-4111-8111-111111111111', 'a'*64, 'upgrade']
            code = """from pathlib import Path
import sys
sys.path.insert(0, sys.argv[1])
import vm_revision_operator as op
with op.lock(Path(sys.argv[2])):
    print("held", flush=True)
    input()
"""
            with subprocess.Popen([sys.executable, '-c', code, str(Path(operator.__file__).parent), str(root)],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as holder:
                try:
                    self.assertEqual(holder.stdout.readline().strip(), 'held')
                    with self.assertRaises(BlockingIOError):
                        with operator.lock(root):
                            self.fail('second operator crossed the mutation lock')
                    contender = subprocess.run(args, capture_output=True, text=True, timeout=10)
                    self.assertEqual(contender.returncode, 1)
                finally:
                    holder.communicate('done\n', timeout=10)
            with operator.lock(root):
                self.assertTrue((root / '.operator.lock').exists())

    def test_unchanged_upstream_lock_rejected_before_cloud(self):
        source = Path(operator.__file__).parent
        config = dict(facts={'TenantId': 'tenant', 'SubscriptionId': 'sub', 'VmId': 'vm', 'VmInstanceId': 'instance',
                             'EnvironmentName': 'env', 'Fqdn': 'fqdn'})
        binding = {**config['facts'], 'Origin': 'https://fqdn'}
        args = SimpleNamespace(owned_export='facts', deployment_binding='binding', target_source=source,
                               original_lock=source / 'zentral-source.lock.json')
        cli = unittest.mock.Mock()
        load = operator.load
        def selected(path):
            return {'facts': config['facts'], 'binding': binding}[path] if path in ('facts', 'binding') else load(path)
        with patch.object(operator, 'load', side_effect=selected), patch.object(operator, 'validate_facts'):
            with self.assertRaisesRegex(ValueError, 'No materially different'):
                operator.prepare(args, None, cli)
        cli.assert_not_called()

    def test_derive_prepare_inputs_and_stage_only_pinned_chunks(self):
        fixture = fixtures.RevisionMaintenance()
        fixture.setUp()
        evidence, pins = fixture.evidence, fixture.pins
        facts = evidence['facts']
        binding = {**facts, 'Origin': 'https://'+facts['Fqdn'], 'ImageId': 'sha256:'+'f'*64}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            def put(name, obj):
                path = root / name
                path.write_bytes(operator.encoded(obj))
                return path
            request = put('request', {'scope': 'azd-santa-backup-maintenance-v1',
                'target': {key: facts[key] for key in ('VmId', 'VmInstanceId')},
                'manifest_sha256': pins['original_manifest_sha256'],
                'generation_sha256': pins['original_generation_sha256'], 'recipient_sha256': 'f'*64})
            request_sha = operator.guest.sha(request.read_bytes())
            fields = {'ciphertext_sha256': 'd'*64, 'ciphertext_bytes': 2048, 'recipient_sha256': 'f'*64}
            capture = put('capture', {'scope': 'azd-santa-cold-backup-ciphertext-v1', 'maintenance_sha256': request_sha,
                                     'generation_sha256': pins['original_generation_sha256'], **fields})
            completion = put('completion', {'request_sha256': request_sha,
                'generation_sha256': pins['original_generation_sha256'],
                'ciphertext_receipt_sha256': operator.guest.sha(capture.read_bytes())})
            authentication = put('authentication', {'scope': 'sealed-backup-ciphertext-authentication-v1',
                                                       'plaintext_released': False, **fields})
            with patch.object(operator, 'revision', side_effect=['1'*40, '2'*40]), \
                 patch.object(operator.disk, 'assert_account'), patch.object(operator.disk, 'collect', return_value=evidence):
                args = SimpleNamespace(owned_export=put('facts', facts), deployment_binding=put('binding', binding),
                    target_source=Path(operator.__file__).parent, original_lock=put('lock', {'commit': '1'*40}),
                    target_image='sha256:'+'7'*64, account='operator@example.invalid', request=request, completion=completion,
                    capture=capture, authentication=authentication, snapshot=pins['snapshot_id'],
                    candidate_disk=pins['candidate_disk']['id'], migration_review=put('review', [['app', '0002_change']]))
                result = operator.prepare(args, root, lambda command: evidence['snapshot'])
            folder = operator.operation_folder(root, facts['VmInstanceId'], result['operation'])
            record = operator.load(folder / 'operation.json')
            self.assertEqual(record['expected']['backup_request_sha256'], request_sha)
            self.assertEqual(record['pins']['original_disk'], pins['original_disk'])
            self.assertEqual(record['expected']['migration_plan_sha256'],
                             operator.guest.sha(b'[["app","0002_change"]]'))
            parts = []
            def invoke(_, request):
                if request['action'] == 'chunk':
                    raw = base64.b64decode(request['data'], validate=True)
                    self.assertLessEqual(len(raw), 9600)
                    parts.append(raw)
                    return {'chunk': request['index'], 'sha256': operator.guest.sha(raw)}
                self.assertEqual(request['archive_sha256'], operator.guest.sha(b''.join(parts)))
                return {'selection_sha256': '8'*64, 'original': False}
            reply = operator.stage(folder, record, invoke=invoke)
            self.assertEqual(reply, operator.load(folder / 'selection.json'))

    def test_run_command_verifies_nonce_and_pins_inline_transport(self):
        owner = {'VmId': '/fixture', 'SubscriptionId': 'fixture'}
        code = Path(operator.__file__).parent
        record = {'evidence': {'facts': owner}, 'target': {}, 'operation': 'a'*64}
        for filename, key in (('vm_candidate_runtime.py', 'adapter_sha256'),
                              ('vm_revision_operator_guest.py', 'worker_sha256')):
            record[key] = operator.guest.sha((code / filename).read_bytes())
        def response(command, **_):
            text = Path(command[command.index('--scripts')+1][1:]).read_text()
            self.assertLess(len(text), 60*1024)
            request = re.search(r'SANTA_REVISION_REQUEST"\]=\'([^\']+)\'', text)[1]
            nonce = json.loads(base64.b64decode(request))['nonce']
            return {'value': [{'code': 'ComponentStatus/StdOut/succeeded',
                'message': 'SANTA_REVISION_JSON:' + json.dumps({'nonce': nonce, 'result': {'state': 'fixture'}})}]}
        self.assertEqual(operator.run_command(record, {'action': 'observe'}, response), {'state': 'fixture'})
        record['worker_sha256'] = '0'*64
        with self.assertRaises(ValueError):
            operator.run_command(record, {'action': 'observe'}, response)


if __name__ == '__main__':
    unittest.main()
