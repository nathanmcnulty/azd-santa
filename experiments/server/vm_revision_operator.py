"""Operator entry point for a privately retained Santa generation change (Linux)."""
import argparse
import ast
import base64
from contextlib import contextmanager
import fcntl
import gzip
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import uuid
import zipfile

import vm_candidate_runtime as guest
import vm_revision_maintenance as disk
from prepare_https_proxy import validate_facts
from retained_image_operator import journal_root
from retained_image_sas import sync_directory, write_record

HERE = Path(__file__).resolve().parent


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def load(path):
    return guest.document(disk.read(path))


def append(path, value):
    write_record(path, value)
    sync_directory(path.parent)


@contextmanager
def lock(root):
    descriptor = os.open(root / '.operator.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(descriptor)


def resource_id(value, subscription, kind):
    disk.need(re.fullmatch('/subscriptions/' + subscription + r'/resourceGroups/[A-Za-z0-9_.()\-]{1,90}'
                           + '/providers/Microsoft.Compute/' + kind + r'/[A-Za-z0-9_-]{1,80}',
                          value, re.IGNORECASE), 'Expected exact selected subscription resource ID')
    return value


def revision(lock, controller=None):
    value = load(lock)
    commit = value['commit']
    disk.need(re.fullmatch(r'[a-f0-9]{40}', commit)
              and value['repository'] == 'https://github.com/zentralopensource/zentral'
              and value['archiveUrl'] == 'https://codeload.github.com/zentralopensource/zentral/tar.gz/' + commit,
              'Expected reviewed Zentral source provenance')
    disk.digest(value['archiveSha256'])
    if controller is not None:
        tree = ast.parse(controller.read_bytes())
        versions = [ast.literal_eval(node.value) for node in tree.body if isinstance(node, ast.Assign)
                    and any(isinstance(target, ast.Name) and target.id == 'COMMIT' for target in node.targets)]
        disk.need(versions == [commit], 'Candidate controller and source lock disagree')
    return commit


def bundle_source(path):
    outputs = {}
    for name in guest.SOURCE_FILES:
        source = path / name
        disk.need(source.is_file() and not source.is_symlink(), 'Reviewed candidate source file required')
        outputs[name] = disk.read(source)
        disk.need(0 < len(outputs[name]) <= 262144, 'Candidate source file exceeds bound')
    manifest = encoded({'scope': 'azd-santa-vm-candidate-source-v1',
                        'files': {name: {'sha256': guest.sha(raw)} for name, raw in outputs.items()}})
    outputs['bundle.json'] = manifest
    outputs['vm_candidate_runtime.py'] = (HERE / 'vm_candidate_runtime.py').read_bytes()
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        for name, raw in outputs.items():
            archive.writestr(zipfile.ZipInfo(name), raw, compress_type=zipfile.ZIP_DEFLATED)
    raw = stream.getvalue()
    disk.need(len(raw) <= 24 * 9600, 'Guest bundle exceeds the bounded Run Command transport')
    return raw, guest.sha(manifest), guest.sha(outputs['vm_candidate_runtime.py'])


def prepare(args, root, cli=disk.azure):
    facts, binding = load(args.owned_export), load(args.deployment_binding)
    validate_facts(facts)
    disk.need(all(binding[key] == facts[key] for key in ('TenantId', 'SubscriptionId', 'VmId', 'VmInstanceId', 'EnvironmentName'))
              and binding['Origin'] == 'https://' + facts['Fqdn'], 'Deployment binding differs from owned HTTPS export')
    source = Path(args.target_source)
    old_commit, target_commit = revision(args.original_lock), revision(source / 'zentral-source.lock.json', source / 'runtime_service.py')
    disk.need(old_commit != target_commit, 'No materially different reviewed upstream revision pair')
    disk.need(re.fullmatch(r'sha256:[a-f0-9]{64}', args.target_image) and args.target_image != binding['ImageId'],
              'Target image must be immutable and distinct')
    migrations = load(args.migration_review)
    disk.need(isinstance(migrations, list) and all(isinstance(row, list) and len(row) == 2
              and all(isinstance(value, str) and re.fullmatch(r'\w{1,150}', value, re.ASCII) for value in row)
              for row in migrations), 'Supply a reviewed ordered forward migration list')
    archive, target_revision, adapter_sha = bundle_source(source)
    request, completion, capture = [disk.read(path) for path in (args.request, args.completion, args.capture)]
    request_doc, capture_doc = guest.document(request), guest.document(capture)
    auth = load(args.authentication)
    sub = facts['SubscriptionId']
    base = facts['VmId'].split('/providers/')[0] + '/providers/Microsoft.Network/'
    snapshot, candidate = resource_id(args.snapshot, sub, 'snapshots'), resource_id(args.candidate_disk, sub, 'disks')
    disk.assert_account(facts, {'expected_account': args.account}, cli)

    def query_snapshot():
        row = cli(['az', 'rest', '--method', 'get', '--url', 'https://management.azure.com' + snapshot
                   + '?api-version=2024-03-02', '--subscription', sub, '--output', 'json'])
        disk.need(disk.same_id(row['id'], snapshot), 'Snapshot ID changed')
        return resource_id(row['properties']['creationData']['sourceResourceId'], sub, 'disks')
    pins = dict(expected_account=args.account, vm_instance_id=facts['VmInstanceId'],
                original_manifest_sha256=request_doc['manifest_sha256'],
                original_generation_sha256=request_doc['generation_sha256'],
                ciphertext_sha256=capture_doc['ciphertext_sha256'],
                original_revision=guest.sha(disk.read(args.original_lock)), candidate_revision=target_revision)
    disk.check_backup(request, completion, capture, auth, facts, pins)
    ids = dict(vm=facts['VmId'], original=query_snapshot(), candidate=candidate, snapshot=snapshot, nic=facts['NicId'],
               nsg=base+'networkSecurityGroups/nsg-santa-lab', subnet=base+'virtualNetworks/vnet-santa-lab/subnets/host')
    evidence = disk.collect(facts, ids, pins, cli)
    pins.update(snapshot_id=snapshot, snapshot_unique_id=evidence['snapshot']['properties']['uniqueId'])
    for name in ('original', 'candidate'):
        pins[name+'_disk'] = dict(id=ids[name], unique_id=evidence[name]['properties']['uniqueId'])
    plan = disk.evaluate('upgrade', evidence, pins)
    expected = dict(old_commit=old_commit, target_commit=target_commit, image_id=args.target_image,
                    original_manifest_sha256=pins['original_manifest_sha256'],
                    original_generation_sha256=pins['original_generation_sha256'],
                    candidate_revision=target_revision, backup_request_sha256=guest.sha(request),
                    migration_plan_sha256=guest.sha(encoded(migrations)))
    target = dict(vm_id=facts['VmId'], vm_instance_id=facts['VmInstanceId'], original_disk_id=ids['original'],
                  candidate_disk_id=candidate, candidate_disk=pins['candidate_disk'],
                  snapshot_unique_id=pins['snapshot_unique_id'])
    operation = guest.sha(encoded({'target': target, 'expected': expected}))
    vm_root = root / facts['VmInstanceId']
    vm_root.mkdir(mode=0o700, exist_ok=True)
    journal_root(vm_root)
    folder = vm_root / operation
    record = dict(operation=operation, evidence=evidence, pins=pins, binding=binding,
                  target=target, expected=expected, adapter_sha256=adapter_sha, archive_sha256=guest.sha(archive),
                  worker_sha256=guest.sha((HERE / 'vm_revision_operator_guest.py').read_bytes()))
    if folder.exists():
        journal_root(folder)
        current = load(folder / 'operation.json')
        disk.need(all(current[key] == record[key] for key in record if key != 'evidence')
                  and guest.sha((folder / 'bundle.zip').read_bytes()) == record['archive_sha256'],
                  'Existing operation binding differs')
    else:
        folder.mkdir(mode=0o700)
        guest.write_bytes(folder / 'bundle.zip', archive)
        append(folder / 'operation.json', record)
        sync_directory(vm_root)
    return {'operation': operation, 'source_commit': old_commit, 'target_commit': target_commit,
            'migration_plan_sha256': expected['migration_plan_sha256'],
            'plan_sha256': disk.plan_digest(plan, evidence, pins)}


def operation_folder(root, vm_instance, operation):
    disk.need(re.fullmatch(disk.GUID, vm_instance) and re.fullmatch(disk.HEX, operation), 'Exact operation required')
    return journal_root(root / vm_instance / operation)


def swap_intent(folder, pins, direction):
    return folder / (pins['vm_instance_id'] + '-' + direction + '.json')


def require_settled(folder):
    vm_root = folder.parent
    journal = vm_root.parent
    names = {vm_root.name + '-upgrade.json', vm_root.name + '-rollback.json'}
    intents = [path for path in vm_root.glob('*/*.json') if path.name in names]
    intents.extend(journal / name for name in names if (journal / name).exists())
    for path in intents:
        observed = path.with_suffix('.observed.json')
        disk.need(observed.is_file() and not observed.is_symlink()
                  and load(observed)['intent_sha256'] == guest.sha(disk.read(path)),
                  'Earlier disk write is unresolved. Observe its original operation first.')


def mark_observed(path, observation):
    if not observation.get('intent_target_observed'):
        return
    settled = path.with_suffix('.observed.json')
    digest = guest.sha(disk.read(path))
    if settled.exists():
        disk.need(load(settled)['intent_sha256'] == digest, 'Settled intent changed')
    else:
        append(settled, {'intent_sha256': digest, 'attached': observation['attached']})


def run_command(record, request, cli=disk.azure):
    nonce = uuid.uuid4().hex
    request = {**request, 'nonce': nonce, 'target': record['target'], 'operation': record['operation']}
    files = {}
    for name, pin in (('vm_candidate_runtime.py', 'adapter_sha256'), ('vm_revision_operator_guest.py', 'worker_sha256')):
        source = (HERE / name).read_bytes()
        disk.need(guest.sha(source) == record[pin], 'Operator guest transport changed during the operation')
        files[name] = base64.b64encode(source).decode()
    loader = (
        'import base64,gzip,json,os,sys,types\n'
        f'files=json.loads(gzip.decompress(base64.b64decode({base64.b64encode(gzip.compress(encoded(files))).decode()!r})))\n'
        f'os.environ["SANTA_REVISION_REQUEST"]={base64.b64encode(encoded(request)).decode()!r}\n'
        'for name,body in files.items():\n'
        ' module=types.ModuleType(name[:-3]); module.__file__=name; sys.modules[module.__name__]=module\n'
        ' exec(compile(base64.b64decode(body),name,"exec"),module.__dict__)\n'
        'sys.modules["vm_revision_operator_guest"].main()\n')
    script = "set -eu\n/usr/bin/python3 -I - <<'SANTA_REVISION_PY'\n" + loader + "SANTA_REVISION_PY\n"
    disk.need(len(script.encode()) <= 60 * 1024, 'Run Command frame exceeds bound')
    facts = record['evidence']['facts']
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / 'run.sh'
        guest.write_bytes(path, script.encode())
        response = cli(['az', 'vm', 'run-command', 'invoke', '--ids', facts['VmId'], '--subscription',
                        facts['SubscriptionId'], '--command-id', 'RunShellScript', '--scripts', '@' + str(path),
                        '--output', 'json', '--only-show-errors'], timeout=150)
    lines = [line.split(':', 1)[1] for item in response['value'] if item['code'].endswith('/StdOut/succeeded')
             for line in item['message'].splitlines() if line.startswith('SANTA_REVISION_JSON:')]
    disk.need(len(lines) == 1, 'Guest response missing or ambiguous')
    result = guest.document(lines[0])
    disk.need(result['nonce'] == nonce, 'Guest response nonce changed')
    return result['result']


def stage(folder, record, *, original=False, invoke=run_command):
    archive = (folder / 'bundle.zip').read_bytes()
    disk.need(guest.sha(archive) == record['archive_sha256'], 'Staged local bundle differs')
    parts = [archive[i:i+9600] for i in range(0, len(archive), 9600)]
    prefix = 'original-' if original else ''
    for index, part in enumerate(parts):
        out = invoke(record, dict(action=prefix+'chunk', index=index, data=base64.b64encode(part).decode()))
        disk.need(out == {'chunk': index, 'sha256': guest.sha(part)}, 'Guest chunk acknowledgement differs')
    reply = invoke(record, dict(action=prefix+'prepare', count=len(parts), archive_sha256=record['archive_sha256'],
                               binding=record['binding'], expected=record['expected'], adapter_sha256=record['adapter_sha256']))
    disk.digest(reply['selection_sha256'])
    disk.need(reply['original'] is original, 'Guest boot disk variant changed')
    destination = folder / (prefix+'selection.json')
    if destination.exists():
        disk.need(load(destination) == reply, 'Existing guest selection changed')
    else:
        append(destination, reply)
    return reply


def run_phase(args, folder):
    record = load(folder / 'operation.json')
    disk.need(record['operation'] == folder.name, 'Operation path and intent differ')
    evidence, pins = record['evidence'], record['pins']
    if args.action.startswith('disk-'):
        intent = swap_intent(folder, pins, args.direction)
        if args.action == 'disk-observe':
            result = disk.observe_swap(evidence, pins, intent)
            mark_observed(intent, result)
            return result
        require_settled(folder)
        fresh = disk.refresh(evidence, pins, disk.azure)
        if args.action == 'disk-apply':
            result = disk.apply_swap(args.direction, fresh, pins, args.approved, intent)
            mark_observed(intent, {**result, 'intent_target_observed': True})
            return result
        result = disk.evaluate(args.direction, fresh, pins)
        result['plan_sha256'] = disk.plan_digest(result, fresh, pins)
        return result
    require_settled(folder)
    original = args.action.startswith('original-')
    direction = 'rollback' if original else 'upgrade'
    own_intent = swap_intent(folder, pins, direction)
    disk.need(own_intent.is_file() and own_intent.with_suffix('.observed.json').is_file(),
              'Observe the exact disk change for this operation before guest staging')
    fresh = disk.collect(evidence['facts'], {name: evidence[name]['id'] for name in disk.RESOURCE_KEYS}, pins, disk.azure)
    observed = disk.evaluate('observe', fresh, pins, running=True)
    disk.need(observed['attached'] == ('original' if original else 'candidate'), 'Guest boot disk differs from selected action')
    if args.action in ('guest-stage', 'original-stage'):
        reply = stage(folder, record, original=original)
        if original:
            return reply
        return run_command(record, dict(action='plan', selection_sha256=reply['selection_sha256'],
                                        adapter_sha256=record['adapter_sha256']))
    prefix = 'original-' if original else ''
    chosen = load(folder / (prefix+'selection.json'))['selection_sha256']
    action = args.action if original else args.action.removeprefix('guest-')
    if args.action in ('guest-apply', 'original-resume'):
        disk.need(args.approved == chosen, 'Exact reviewed guest plan digest required')
        append(folder / (args.action + '.json'), {'selection_sha256': chosen})
    return run_command(record, dict(action=action, selection_sha256=chosen, adapter_sha256=record['adapter_sha256']))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--journal', required=True, type=Path)
    actions = parser.add_subparsers(dest='action', required=True)
    build = actions.add_parser('prepare')
    for arg in ('owned-export', 'deployment-binding', 'request', 'completion', 'capture', 'authentication',
                'snapshot', 'candidate-disk', 'original-lock', 'target-source', 'target-image', 'migration-review', 'account'):
        build.add_argument('--'+arg, required=True)
    for action in ('disk-plan', 'disk-apply', 'disk-observe', 'guest-stage', 'guest-apply', 'guest-observe',
                   'original-stage', 'original-resume', 'original-observe'):
        phase = actions.add_parser(action)
        phase.add_argument('vm_instance')
        phase.add_argument('operation')
        if action.startswith('disk-'):
            phase.add_argument('direction', choices=('upgrade', 'rollback'))
        if action in ('disk-apply', 'guest-apply', 'original-resume'):
            phase.add_argument('--approved', required=True)
    args = parser.parse_args()
    try:
        root = journal_root(args.journal)
        with lock(root):
            result = prepare(args, root) if args.action == 'prepare' else run_phase(
                args, operation_folder(root, args.vm_instance, args.operation))
        print(encoded(result).decode())
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as error:
        if str(error) == 'No materially different reviewed upstream revision pair':
            parser.exit(1, str(error) + '. Supply reviewed source and target locks with different commits.\n')
        parser.exit(1, 'Revision operation rejected or unknown. Preserve the journal and observe the exact submitted operation.\n')


if __name__ == '__main__':
    main()
