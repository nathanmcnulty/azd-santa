"""Plan or verify a closed pilot's OS-disk revision change from private evidence.

The operator collects fresh ARM readbacks and performs the reviewed Azure command.
This tool neither contacts Azure nor starts a VM, listener, or migration.
"""

import argparse
import hashlib
import json
import re
from pathlib import Path

from blob_retention import unique
from certificate_ingress import plan as closed_network_plan

HEX = r'[a-f0-9]{64}'
GUID = r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}'


def need(condition, message):
    if not condition:
        raise ValueError(message)


def digest(value):
    need(isinstance(value, str) and re.fullmatch(HEX, value), 'Expected SHA-256 digest')
    return value


def check_backup(request_bytes, completion_bytes, capture_bytes, authentication, facts, pins):
    request, completion, capture = (json.loads(raw, object_pairs_hook=unique)
                                    for raw in (request_bytes, completion_bytes, capture_bytes))
    request_sha = hashlib.sha256(request_bytes).hexdigest()
    generation = digest(pins['original_generation_sha256'])
    need(request['scope'] == 'azd-santa-backup-maintenance-v1'
         and request['target'] == {key: facts[key] for key in ('VmId', 'VmInstanceId')}
         and request['manifest_sha256'] == digest(pins['original_manifest_sha256'])
         and request['generation_sha256'] == generation,
         'Capture request does not bind the selected original generation')
    need(completion == {'request_sha256': request_sha, 'generation_sha256': generation,
                        'ciphertext_receipt_sha256': hashlib.sha256(capture_bytes).hexdigest()},
         'Backup maintenance completion does not bind the capture receipt')
    need(capture['scope'] == 'azd-santa-cold-backup-ciphertext-v1'
         and capture['generation_sha256'] == generation and capture['maintenance_sha256'] == request_sha
         and capture['recipient_sha256'] == digest(request['recipient_sha256']),
         'Capture receipt does not match the completed maintenance operation')
    need(authentication['scope'] == 'sealed-backup-ciphertext-authentication-v1'
         and authentication['plaintext_released'] is False
         and type(capture['ciphertext_bytes']) is int and capture['ciphertext_bytes'] > 0
         and all(authentication[key] == capture[key] for key in
                 ('ciphertext_sha256', 'ciphertext_bytes', 'recipient_sha256'))
         and digest(pins['ciphertext_sha256']) == digest(capture['ciphertext_sha256']),
         'Independent archive authentication does not match this capture')


def check_candidate(raw, pins):
    receipt = json.loads(raw, object_pairs_hook=unique)
    need(hashlib.sha256(raw).hexdigest() == digest(pins['candidate_review_sha256'])
         and receipt['scope'] == 'azd-santa-vm-candidate-disk-review-v1'
         and receipt['disk'] == pins['candidate_disk']
         and receipt['snapshot_unique_id'] == pins['snapshot_unique_id']
         and receipt['original_generation_sha256'] == pins['original_generation_sha256']
         and receipt['source_bundle_sha256'] == pins['candidate_revision']
         and re.fullmatch(r'sha256:' + HEX, receipt['image_id'])
         and digest(receipt['manifest_sha256']) and digest(receipt['generation_sha256']),
         'Candidate staging review does not bind the selected revision and disk')


def same_id(actual, expected):
    return isinstance(actual, str) and actual.lower() == expected.lower()


def disk_identity(disk, expected_id, expected_unique, *, location, attached_vm=None):
    props = disk['properties']
    security = props['securityProfile']
    disk_id = re.fullmatch(
        r'/subscriptions/' + GUID + r'/resourceGroups/[a-z0-9_.()\-]{1,90}/providers/Microsoft.Compute/disks/[a-z0-9_-]{1,80}',
        expected_id, re.IGNORECASE)
    need(disk_id and re.fullmatch(GUID, expected_unique) and same_id(disk['id'], expected_id)
         and props['uniqueId'] == expected_unique and disk['location'] == location,
         'Disk identity or location differs from the selection')
    need(props['provisioningState'] == 'Succeeded'
         and props['osType'] == 'Linux' and props['hyperVGeneration'] == 'V2'
         and props['diskSizeGB'] == 32 and disk['sku']['name'] == 'StandardSSD_LRS'
         and security['securityType'] == 'TrustedLaunch'
         and props['encryption']['type'] == 'EncryptionAtRestWithPlatformKey'
         and not props.get('encryptionSettingsCollection'),
         'Disk does not match the pilot storage profile')
    if attached_vm is None:
        need(not disk.get('managedBy') and not disk.get('managedByExtended')
             and props['diskState'] == 'Unattached', 'Destination disk must be unattached')
    else:
        need(same_id(disk.get('managedBy'), attached_vm) and not disk.get('managedByExtended')
             and props['diskState'] == 'Reserved', 'Current disk is not attached to the selected VM')


def evaluate(action, evidence, pins):
    facts, vm, snapshot = (evidence[key] for key in ('facts', 'vm', 'snapshot'))
    # Reuse the exact owned subnet and deny-all rule verifier. Discard its open-policy proposal.
    closed_network_plan(facts, evidence['nsg'], evidence['subnet'], evidence['nic'])
    need(same_id(vm['id'], facts['VmId']) and vm['properties']['vmId'] == facts['VmInstanceId']
         and facts['VmInstanceId'] == pins['vm_instance_id'], 'Selected VM identity changed')
    checks = vm['properties']
    storage = checks['storageProfile']
    security = checks['securityProfile']
    need(checks['provisioningState'] == 'Succeeded'
         and checks['hardwareProfile']['vmSize'] == 'Standard_B2als_v2'
         and security['securityType'] == 'TrustedLaunch'
         and security['uefiSettings'] == {'secureBootEnabled': True, 'vTpmEnabled': True}
         and storage['dataDisks'] == [] and not storage['osDisk'].get('diffDiskSettings')
         and storage['osDisk']['deleteOption'] == 'Detach'
         and len(checks['networkProfile']['networkInterfaces']) == 1
         and same_id(checks['networkProfile']['networkInterfaces'][0]['id'], facts['NicId'])
         and evidence['power_state'] == 'PowerState/deallocated',
         'Expected the owned deallocated single-disk VM with OS-disk retention')
    old, new = pins['original_disk'], pins['candidate_disk']
    need(not same_id(old['id'], new['id']) and old['unique_id'] != new['unique_id']
         and old['id'].split('/')[2].lower() == vm['id'].split('/')[2].lower()
         and new['id'].split('/')[2].lower() == vm['id'].split('/')[2].lower(),
         'The disk pair must be distinct and belong to the VM subscription')
    need(digest(pins['original_revision']) != digest(pins['candidate_revision']), 'Select a different candidate revision')
    current_id = storage['osDisk']['managedDisk']['id']
    current = next((name for name, disk in (('original', old), ('candidate', new))
                    if same_id(current_id, disk['id'])), None)
    need(current is not None, 'Unexpected attached disk; stop and inspect')
    for name, selection in (('original', old), ('candidate', new)):
        disk_identity(evidence[name], selection['id'], selection['unique_id'],
                      location=vm['location'], attached_vm=vm['id'] if name == current else None)
    sp = snapshot['properties']
    snapshot_id = re.fullmatch(
        r'/subscriptions/' + GUID + r'/resourceGroups/[a-z0-9_.()\-]{1,90}/providers/Microsoft.Compute/snapshots/[a-z0-9_-]{1,80}',
        pins['snapshot_id'], re.IGNORECASE)
    need(snapshot_id and re.fullmatch(GUID, pins['snapshot_unique_id'])
         and not same_id(snapshot['id'].split('/')[4], vm['id'].split('/')[4])
         and same_id(snapshot['id'], pins['snapshot_id']) and sp['uniqueId'] == pins['snapshot_unique_id']
         and snapshot['location'] == vm['location'] and sp['provisioningState'] == 'Succeeded'
         and sp['creationData']['createOption'] == 'Copy' and sp['incremental'] is True and sp['diskSizeGB'] == 32
         and sp['networkAccessPolicy'] == 'DenyAll' and sp['publicNetworkAccess'] == 'Disabled'
         and same_id(sp['creationData']['sourceResourceId'], old['id'])
         and sp['creationData']['sourceUniqueId'] == old['unique_id'],
         'Expected the independently retained private snapshot of the original disk')
    candidate_creation = evidence['candidate']['properties']['creationData']
    need(candidate_creation['createOption'] == 'Copy'
         and same_id(candidate_creation['sourceResourceId'], pins['snapshot_id'])
         and candidate_creation['sourceUniqueId'] == pins['snapshot_unique_id'],
         'Candidate disk must descend from the pinned backup snapshot')

    result = {'attached': current, 'vm_instance_id': pins['vm_instance_id'],
              'revision_selected': pins[current + '_revision'], 'guest_verified': False}
    if action == 'observe':
        return result
    need(action in ('upgrade', 'rollback'), 'Unknown maintenance action')
    source, target = ('original', 'candidate') if action == 'upgrade' else ('candidate', 'original')
    need(current == source, 'Unexpected source disk; observe and reconcile before proceeding')
    result['command'] = ['az', 'vm', 'update', '--ids', vm['id'], '--subscription', facts['SubscriptionId'],
                         '--os-disk', pins[target + '_disk']['id']]
    result['expected_attachment'] = target
    return result


def read(path):
    with Path(path).open('rb') as stream:
        raw = stream.read(1024 * 1024 + 1)
    need(len(raw) <= 1024 * 1024, 'Maintenance evidence exceeds size limit')
    return raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('upgrade', 'rollback', 'observe'))
    for field in ('evidence', 'pins', 'request', 'completion', 'capture', 'authentication', 'candidate-review'):
        parser.add_argument('--' + field, required=True)
    args = parser.parse_args()
    try:
        evidence, pins, authentication = (json.loads(read(path), object_pairs_hook=unique)
                                           for path in (args.evidence, args.pins, args.authentication))
        check_backup(read(args.request), read(args.completion), read(args.capture),
                     authentication, evidence['facts'], pins)
        check_candidate(read(args.candidate_review), pins)
        print(json.dumps(evaluate(args.action, evidence, pins), sort_keys=True))
    except (KeyError, TypeError, ValueError, OSError):
        parser.exit(1, 'Maintenance evidence rejected. Preserve the disks and reconcile the selection privately.\n')


if __name__ == '__main__':
    main()
