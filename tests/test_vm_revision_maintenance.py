"""Offline selected generation, disk lineage, cutover and rollback fixtures."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import test_https_edge as network_fixture
import vm_revision_maintenance as maintenance


class RevisionMaintenance(unittest.TestCase):
    def setUp(self):
        network = network_fixture.CertificateWindow()
        network.setUp()
        facts = network.selected
        self.facts = facts
        base = facts['VmId'].split('/providers/')[0]
        original = base + '/providers/Microsoft.Compute/disks/original'
        candidate = base + '/providers/Microsoft.Compute/disks/candidate'
        snapshot = base.rsplit('/', 1)[0] + '/backup/providers/Microsoft.Compute/snapshots/baseline'
        self.pins = dict(vm_instance_id=facts['VmInstanceId'], original_revision='a'*64,
                         candidate_revision='b'*64, original_manifest_sha256='c'*64,
                         original_generation_sha256='d'*64, ciphertext_sha256='e'*64,
                         original_disk={'id': original, 'unique_id': '1'*8+'-1111-4111-8111-'+'1'*12},
                         candidate_disk={'id': candidate, 'unique_id': '2'*8+'-2222-4222-8222-'+'2'*12},
                         snapshot_id=snapshot, snapshot_unique_id='3'*8+'-3333-4333-8333-'+'3'*12)
        vm = dict(id=facts['VmId'], location='westus2', properties=dict(
            vmId=facts['VmInstanceId'], provisioningState='Succeeded',
            hardwareProfile={'vmSize': 'Standard_B2als_v2'},
            securityProfile=dict(securityType='TrustedLaunch', uefiSettings=dict(secureBootEnabled=True, vTpmEnabled=True)),
            networkProfile=dict(networkInterfaces=[{'id': facts['NicId']}]),
            storageProfile=dict(dataDisks=[], osDisk=dict(deleteOption='Detach', managedDisk={'id': original}))))
        self.evidence = dict(facts=facts, vm=vm, power_state='PowerState/deallocated',
                             nsg=network.view, nic=network.arm_views[facts['NicId']],
                             subnet=network.arm_views[network.intent['subnet_id']])
        for name in ('original', 'candidate'):
            disk = self.pins[name + '_disk']
            self.evidence[name] = dict(id=disk['id'], location='westus2', sku={'name': 'StandardSSD_LRS'},
                properties=dict(uniqueId=disk['unique_id'], provisioningState='Succeeded', osType='Linux',
                                hyperVGeneration='V2', diskSizeGB=32, securityProfile={'securityType': 'TrustedLaunch'},
                                encryption={'type': 'EncryptionAtRestWithPlatformKey'}))
        self.evidence['candidate']['properties']['creationData'] = dict(
            createOption='Copy', sourceResourceId=snapshot, sourceUniqueId=self.pins['snapshot_unique_id'])
        self.evidence['snapshot'] = dict(id=snapshot, location='westus2', properties=dict(
            uniqueId=self.pins['snapshot_unique_id'], provisioningState='Succeeded', incremental=True, diskSizeGB=32,
            networkAccessPolicy='DenyAll', publicNetworkAccess='Disabled',
            creationData=dict(createOption='Copy', sourceResourceId=original, sourceUniqueId=self.pins['original_disk']['unique_id'])))
        self.attach('original')

    def attach(self, name):
        for disk in ('original', 'candidate'):
            self.evidence[disk]['managedBy'] = self.facts['VmId'] if disk == name else None
            self.evidence[disk]['properties']['diskState'] = 'Reserved' if disk == name else 'Unattached'
        self.evidence['vm']['properties']['storageProfile']['osDisk']['managedDisk']['id'] = self.pins[name+'_disk']['id']

    def evaluate(self, action):
        return maintenance.evaluate(action, self.evidence, self.pins)

    def test_revision_cutover_and_failed_candidate_rollback(self):
        command = self.evaluate('upgrade')['command']
        self.assertEqual(command[command.index('--os-disk') + 1], self.pins['candidate_disk']['id'])
        self.attach('candidate')
        observed = self.evaluate('observe')
        self.assertEqual(observed['revision_selected'], self.pins['candidate_revision'])
        self.assertFalse(observed['guest_verified'])
        with self.assertRaises(ValueError):
            self.evaluate('upgrade')
        # Simulate failed boots or health checks, followed by operator deallocation.
        self.evidence['power_state'] = 'PowerState/running'
        with self.assertRaises(ValueError):
            self.evaluate('rollback')
        self.evidence['power_state'] = 'PowerState/deallocated'
        command = self.evaluate('rollback')['command']
        self.assertEqual(command[command.index('--os-disk') + 1], self.pins['original_disk']['id'])
        self.attach('original')
        self.assertEqual(self.evaluate('observe')['revision_selected'], self.pins['original_revision'])

    def test_rejects_recreated_disk_wrong_snapshot_and_open_ingress(self):
        clean = copy.deepcopy(self.evidence)
        faults = [
            lambda e: e['original']['properties'].update(uniqueId=self.pins['candidate_disk']['unique_id']),
            lambda e: e['candidate']['properties']['creationData'].update(sourceUniqueId=self.pins['original_disk']['unique_id']),
            lambda e: e['nsg']['properties']['securityRules'][0]['properties'].update(access='Allow'),
            lambda e: e['vm']['properties']['storageProfile']['osDisk'].update(deleteOption='Delete'),
        ]
        for change in faults:
            self.evidence = copy.deepcopy(clean)
            change(self.evidence)
            with self.assertRaises(ValueError):
                self.evaluate('upgrade')

    def test_review_is_bound_to_the_candidate_disk_and_revision(self):
        review = dict(scope='azd-santa-vm-candidate-disk-review-v1', disk=self.pins['candidate_disk'],
                      snapshot_unique_id=self.pins['snapshot_unique_id'],
                      original_generation_sha256=self.pins['original_generation_sha256'],
                      source_bundle_sha256=self.pins['candidate_revision'], image_id='sha256:'+'1'*64,
                      manifest_sha256='2'*64, generation_sha256='3'*64)
        raw = json.dumps(review).encode()
        self.pins['candidate_review_sha256'] = hashlib.sha256(raw).hexdigest()
        maintenance.check_candidate(raw, self.pins)
        with self.assertRaises(ValueError):
            maintenance.check_candidate(raw+b' ', self.pins)
        self.pins['candidate_revision'] = '4'*64
        with self.assertRaises(ValueError):
            maintenance.check_candidate(raw, self.pins)

    def test_lost_azure_reply_leaves_one_intent_and_observe_does_not_replay(self):
        original = copy.deepcopy(self.evidence)
        self.attach('candidate')
        candidate = copy.deepcopy(self.evidence)
        plan = maintenance.evaluate('upgrade', original, self.pins)
        reviewed = maintenance.plan_digest(plan, original, self.pins)
        writes = []

        def submit(argv, **_):
            writes.append(argv)
            raise TimeoutError('fixture: reply lost after successful disk change')

        with tempfile.TemporaryDirectory() as temporary:
            intent = Path(temporary).resolve(strict=True) / (self.pins['vm_instance_id'] + '-upgrade.json')
            with patch.object(maintenance, 'refresh', side_effect=[original, candidate]):
                with self.assertRaises(TimeoutError):
                    maintenance.apply_swap('upgrade', original, self.pins, reviewed, intent, submit)
                self.assertTrue(intent.exists())
                with self.assertRaises(ValueError):
                    maintenance.apply_swap('upgrade', original, self.pins, reviewed, intent, submit)
                observed = maintenance.observe_swap(original, self.pins, intent, submit)
                self.assertTrue(observed['intent_target_observed'])
            self.assertEqual(writes, [plan['command']])

    def test_authentication_must_bind_the_exact_selected_capture(self):
        as_bytes = lambda value: json.dumps(value).encode()
        sha = lambda raw: hashlib.sha256(raw).hexdigest()
        generation = self.pins['original_generation_sha256']
        request = as_bytes(dict(scope='azd-santa-backup-maintenance-v1',
            target={k: self.facts[k] for k in ('VmId', 'VmInstanceId')},
            manifest_sha256=self.pins['original_manifest_sha256'], generation_sha256=generation,
            recipient_sha256='f'*64))
        fields = dict(ciphertext_sha256=self.pins['ciphertext_sha256'], ciphertext_bytes=2048, recipient_sha256='f'*64)
        capture = as_bytes(dict(scope='azd-santa-cold-backup-ciphertext-v1', generation_sha256=generation,
                                maintenance_sha256=sha(request), **fields))
        completion = as_bytes(dict(request_sha256=sha(request), generation_sha256=generation,
                                   ciphertext_receipt_sha256=sha(capture)))
        authentication = dict(scope='sealed-backup-ciphertext-authentication-v1', plaintext_released=False, **fields)
        maintenance.check_backup(request, completion, capture, authentication, self.facts, self.pins)
        with self.assertRaises(ValueError):
            maintenance.check_backup(request, completion, capture, dict(authentication, ciphertext_bytes=2049),
                                     self.facts, self.pins)
        with self.assertRaises(ValueError):
            maintenance.check_backup(request, completion, capture+b' ', authentication, self.facts, self.pins)


if __name__ == '__main__':
    unittest.main()
