"""Stage a reviewed Santa revision on the selected VM's attached clone disk."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import types
import urllib.request
import uuid

ROOT = Path('/var/lib/azd-santa-qualification')
UNIT = Path('/etc/systemd/system/azd-santa-runtime.service')
SERVICE = UNIT.name
DOCKER = ['docker', '--host', 'unix:///var/run/docker.sock']
APPS = ('web', 'workers', 'celery')
BACKING = ('db', 'redis', 'rabbitmq', 'elastic')
POLICY_FILES = {'policy': 'operator_mfa.py', 'recovery': 'operator_recovery.py',
                'sealed': 'sealed_setup.py', 'admission': 'santa_admission.py'}
SOURCE_FILES = ('runtime_service.py', 'cold_backup.py', 'native_snapshot.py', 'worker_lifecycle.py',
                'prepare_zentral_eval.py', 'test_live_zentral.py', 'database_roles.py',
                'prepare_database_roles.py', *POLICY_FILES.values())
HEX = r'[a-f0-9]{64}'
MIGRATE = """
import hashlib,json
from django.core.management import call_command
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
def need(ok):
    if not ok: raise RuntimeError('Candidate migration boundary rejected')
with connection.cursor() as cursor:
    cursor.execute('SELECT current_user, session_user, current_database()')
    need(cursor.fetchone()==('zentral_owner','zentral_owner','zentral'))
    cursor.execute('SELECT pg_try_advisory_lock(%s,%s)', (1396788820,1094992433))
    need(cursor.fetchone()[0])
    cursor.execute('SET search_path TO public, pg_catalog, pg_temp')
executor=MigrationExecutor(connection)
executor.loader.check_consistent_history(connection)
need(not executor.loader.detect_conflicts())
need(set(executor.loader.applied_migrations) <= set(executor.loader.disk_migrations))
leaves=executor.loader.graph.leaf_nodes()
plan=[[migration.app_label,migration.name] for migration,backwards in executor.migration_plan(leaves) if not backwards]
need(len(plan)==len(executor.migration_plan(leaves)))
digest=hashlib.sha256(json.dumps(plan,separators=(',',':')).encode()).hexdigest()
print('SANTA_MIGRATION_PLAN:'+digest,flush=True)
if apply:
    need(digest==expected)
    call_command('migrate',interactive=False,verbosity=0)
    executor=MigrationExecutor(connection)
    need(not executor.migration_plan(executor.loader.graph.leaf_nodes()))
"""


def need(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def unique(items):
    result = dict(items)
    need(len(result) == len(items), 'Duplicate maintenance document key')
    return result


def document(raw):
    return json.loads(raw, object_pairs_hook=unique)


def secure_file(path, *, private=False, root=ROOT):
    path = Path(path)
    need(path.is_absolute() and path.is_relative_to(root) and path == path.resolve(strict=True),
         'Expected a canonical selected root-owned path')
    for parent in (path.parent, *path.parent.parents):
        info = parent.stat()
        need(info.st_uid == 0 and not info.st_mode & 0o022, 'Untrusted maintenance ancestor')
    info = path.stat()
    need(path.is_file() and info.st_uid == 0 and info.st_nlink == 1
         and not info.st_mode & (0o077 if private else 0o022) and info.st_size <= 2 * 1024**2,
         'Expected one bounded root-owned maintenance file')
    return path.read_bytes()


def pinned(path, expected, **kwargs):
    raw = secure_file(path, **kwargs)
    need(sha(raw) == expected, 'Selected maintenance input changed')
    return raw


def load_controller(path, raw):
    module = types.ModuleType('selected_runtime')
    module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    module.trusted_sources()
    return module


def metadata():
    req = urllib.request.Request(
        'http://169.254.169.254/metadata/instance/compute?api-version=2021-02-01',
        headers={'Metadata': 'true'})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(req, timeout=4) as response:
        raw = response.read(65537)
    need(len(raw) <= 65536, 'Unexpected IMDS response size')
    return document(raw)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def attest_target(selection, observed, *, original=False):
    storage = observed['storageProfile']
    old, new = selection['original_disk_id'].lower(), selection['candidate_disk_id'].lower()
    need(old != new and observed['resourceId'].lower() == selection['vm_id'].lower()
         and observed['vmId'].lower() == selection['vm_instance_id'].lower()
         and storage['osDisk']['managedDisk']['id'].lower() == (old if original else new) and not storage['dataDisks'],
         'IMDS must report the selected VM booted on the exact operation disk')


def candidate_compose(original, image):
    data = json.loads(json.dumps(original))
    old = {data['services'][name]['image'] for name in APPS}
    need(len(old) == 1 and image not in old and re.fullmatch(r'sha256:' + HEX, image),
         'A distinct immutable application image is required')
    for name in APPS:
        data['services'][name]['image'] = image
    return data


def migration_command(runtime, name, env_file, expected, *, apply):
    program = f'apply={apply!r}\nexpected={expected!r}\n' + MIGRATE
    return runtime.command + ['run', '--rm', '--no-deps', '--pull', 'never', '-T', '--name', name,
        '--env-from-file', str(env_file), '--entrypoint', 'python', 'web',
        'server/manage.py', 'shell', '--no-imports', '-c', program]


def write_bytes(path, raw, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, 'wb') as stream:
        if os.name != 'nt':
            os.fchmod(stream.fileno(), mode)
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def checked_unit(runtime, controller, *, active):
    expected = controller.unit_text(Path(controller.__file__), runtime.manifest_path, runtime.digest).encode()
    need(secure_file(UNIT, root=UNIT.parent) == expected, 'Selected runtime unit file changed')
    result = runtime.call('unit-readback', ['systemctl', 'show', SERVICE, '--all',
        '--property=ActiveState,SubState,UnitFileState,FragmentPath,DropInPaths,NeedDaemonReload'],
        record=False)
    fields = dict(line.split('=', 1) for line in result.stdout.splitlines())
    need(fields['FragmentPath'] == str(UNIT) and fields['DropInPaths'] == ''
         and fields['NeedDaemonReload'] == 'no'
         and (fields['ActiveState'], fields['SubState']) == (('active', 'running') if active else ('inactive', 'dead'))
         and fields['UnitFileState'] in (('disabled', 'enabled') if active else ('disabled',)),
         'Unexpected effective runtime unit or service status')


def closed_listener(runtime):
    result = runtime.call('closed-https', ['ss', '-H', '-ltn', 'sport = :443'], record=False)
    need(not result.stdout.strip(), 'TCP443 must remain unbound on this candidate')


def select(selection):
    old_path = Path(selection['original_controller'])
    old = load_controller(old_path, pinned(old_path, selection['original_controller_sha256']))
    bundle_path = Path(selection['candidate_bundle'])
    bundle = document(pinned(bundle_path / 'bundle.json', selection['candidate_revision']))
    hashes = {name: bundle['files'][name]['sha256'] for name in SOURCE_FILES}
    files = {name: pinned(bundle_path / name, hashes[name]) for name in SOURCE_FILES}
    new = load_controller(bundle_path / 'runtime_service.py', files['runtime_service.py'])
    need(bundle_path != old_path.parent and set(new.HELPERS) <= set(SOURCE_FILES)
         and new.ROOT == ROOT and new.UNIT == UNIT and new.APPS == APPS and new.DEPENDENCIES == BACKING,
         'Candidate runtime management interface is incompatible')
    policies = {name: sha(files[file].replace(b'\r\n', b'\n')) for name, file in POLICY_FILES.items()}
    overlays = {new.POLICIES[name]: value for name, value in policies.items()}
    overlays.update(new.WORKER_HASHES)
    overlays['azd_santa_database_roles.py'] = sha(files['database_roles.py'].replace(b'\r\n', b'\n'))
    entrypoint = re.findall(rb"(?m)^OUTPUT = '([a-f0-9]{64})'\r?$", files['prepare_database_roles.py'])
    need(len(entrypoint) == 1, 'Expected one reviewed restricted database entrypoint')
    overlays['../docker-entrypoint.py'] = entrypoint[0].decode('ascii')
    return old, new, policies, overlays


def cold_selection(runtime, selection):
    backup = runtime.backup_module()
    request, request_sha, _ = backup._request(runtime)
    path = runtime.manifest_path.parent / ('backup-' + request['operation_id'])
    complete = document(secure_file(path / 'maintenance-complete.json', private=True))
    need(not (path / 'resume-authorized.json').exists() and not (path / 'resume-authorized.json').is_symlink()
         and request_sha == selection['backup_request_sha256'] == complete['request_sha256']
         and request['generation_sha256'] == selection['original_generation_sha256'] == complete['generation_sha256']
         and request['target'] == {'VmId': selection['vm_id'], 'VmInstanceId': selection['vm_instance_id']},
         'Candidate requires the selected completed capture with original resume unarmed')
    selected = runtime.inspect(running=False)
    runtime.container_generation(selected)
    expected = document(secure_file(path / 'stop-complete.json', private=True))
    need(expected['request_sha256'] == request_sha
         and backup._stopped(runtime, selected, tuple(selected), ('elastic',)) == expected['states'],
         'Original generation is not in its captured stopped state')
    runtime.backing_data()
    return selected


def verify_image(runtime, image, revision, overlays):
    rows = document(runtime.call('candidate-image', DOCKER + ['image', 'inspect', image], record=False).stdout)
    need(len(rows) == 1 and rows[0]['Id'] == image, 'Candidate image is not present by exact ID')
    labels = rows[0]['Config']['Labels']
    need(labels['org.opencontainers.image.revision'] == revision
         and labels['io.azd-santa.variant'] == 'core-experiment', 'Candidate image source label differs')
    code = ('import hashlib; from pathlib import Path; '
            f"files={overlays!r}; assert not Path('/zentral/ee').exists(); "
            "assert all(hashlib.sha256((Path('/zentral/server')/name).read_bytes()).hexdigest()==value "
            "for name,value in files.items())")
    runtime.call('candidate-overlays', DOCKER + ['run', '--rm', '--network', 'none', '--pull', 'never',
                 '--entrypoint', 'python', image, '-I', '-c', code], timeout=90)


def migrate(runtime, env_file, expected):
    need(re.fullmatch(HEX, expected), 'Expected independently reviewed migration plan digest')
    for apply in (False, True):
        name = 'santa-runtime-check-' + uuid.uuid4().hex
        runtime.helpers.add(name)
        try:
            output = runtime.call('migration-apply' if apply else 'migration-plan',
                migration_command(runtime, name, env_file, expected, apply=apply), timeout=600 if apply else 120).stdout
        finally:
            runtime.stop_helpers()
        values = [line.removeprefix('SANTA_MIGRATION_PLAN:') for line in output.splitlines()
                  if line.startswith('SANTA_MIGRATION_PLAN:')]
        need(values == [expected], 'Actual forward-only Django migration plan differs from review')
    runtime.oneoff('verify-restricted-runtime-role', ['server/manage.py', 'operator_database', 'check'])


def prepare_workspace(controller, compose, runtime, path, policies, owner):
    (path / 'conf').mkdir(mode=0o755)
    (path / 'conf').chmod(0o755)
    previous = Path(runtime.binding['compose'])
    for file, expected in runtime.binding['files'].items():
        source = Path(file)
        if source == previous:
            continue
        relative = source.relative_to(previous.parent)
        need(relative == Path('conf/base.json') or (len(relative.parts) == 1 and relative.suffix == '.env'),
             'Unsupported retained runtime configuration layout')
        write_bytes(path / relative, pinned(source, expected), 0o644 if relative.parts[0] == 'conf' else 0o600)
    write_bytes(path / 'migration.env', owner)
    write_bytes(path / 'compose.json', json.dumps(compose, sort_keys=True).encode())
    manifest = controller.prepare(path / 'compose.json', path / 'runtime-service', policies)
    return controller.Runtime(manifest, sha(manifest.read_bytes()))


def stage(old, new, original, plan, path, policies, overlays, selection):
    import fcntl

    checked_unit(original, old, active=False)
    closed_listener(original)
    selected = cold_selection(original, selection)
    compose = candidate_compose(original.data, selection['image_id'])
    owner = pinned(Path(original.binding['compose']).with_name('migration.env'),
                   selection['migration_env_sha256'], private=True)
    db = dict(line.split('=', 1) for line in (Path(original.binding['compose']).with_name('db.env')).read_text().splitlines())
    app = dict(line.split('=', 1) for line in (Path(original.binding['compose']).with_name('runtime.env')).read_text().splitlines())
    need(db['POSTGRES_USER'] == 'zentral_owner' and app['POSTGRES_USER'] == 'zentral_runtime'
         and db['POSTGRES_PASSWORD'] != app['POSTGRES_PASSWORD']
         and dict(line.split('=', 1) for line in owner.decode().splitlines()) ==
         {**app, 'POSTGRES_USER': db['POSTGRES_USER'], 'POSTGRES_PASSWORD': db['POSTGRES_PASSWORD']},
         'Original migration credentials do not match the separated database roles')

    path.mkdir(mode=0o700)
    old.private_write(path / 'intent.json', plan)
    old.sync_directory(path)
    old.sync_directory(path.parent)
    # No automatic resume past this point, including uncertain systemd/Docker replies.
    candidate = None
    installed = False
    try:
        verify_image(original, selection['image_id'], new.COMMIT, overlays)
        candidate = prepare_workspace(new, compose, original, path, policies, owner)
        candidate.call('compose-check', candidate.command + ['config', '--quiet'])
        attest_target(selection, metadata())
        checked_unit(original, old, active=False)
        need(cold_selection(original, selection) == selected, 'Original candidate-disk services drifted')
        lock_path = original.manifest_path.parent / 'supervisor.lock'
        secure_file(lock_path, private=True)
        with lock_path.open('r+b') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            # Retiring this unit and the app containers affects only the working disk.
            checked_unit(original, old, active=False)
            write_bytes(path / 'prior-runtime.service', secure_file(UNIT, root=UNIT.parent))
            old.sync_directory(path)
            UNIT.unlink()
            old.sync_directory(UNIT.parent)
            candidate.call('daemon-reload', ['systemctl', 'daemon-reload'])
            original.start_ids('backing-services', BACKING)
            candidate.call('retire-cloned-apps', DOCKER + ['rm', *(selected[name] for name in APPS)])
            candidate.call('create-candidate-apps', candidate.command + ['up', '--no-start', '--no-deps', '--no-build',
                           '--no-recreate', '--pull', 'never', *APPS], timeout=120)
            ids = candidate.inspect(running=False)
            need(all(ids[name] == selected[name] for name in BACKING)
                 and all(ids[name] != selected[name] for name in APPS), 'Unexpected replacement of retained dependencies')
            database = candidate.rendered['services']['db']['environment']
            candidate.wait('database', lambda: candidate.call('database', candidate.command + ['exec', '-T', 'db',
                'pg_isready', '-U', database['POSTGRES_USER'], '-d', database['POSTGRES_DB']],
                allowed_failure=True, record=False).returncode == 0)
            migrate(candidate, path / 'migration.env', selection['migration_plan_sha256'])
            generation = candidate.bind_admission_fresh()
            new.install_unit(candidate.manifest_path, candidate.digest)
            installed = True
        candidate.call('candidate-start', ['systemctl', 'start', SERVICE], timeout=450)
        ready(candidate, new)
        attest_target(selection, metadata())
        receipt = dict(scope='azd-santa-vm-candidate-disk-review-v1', disk=selection['candidate_disk'],
            snapshot_unique_id=selection['snapshot_unique_id'],
            original_generation_sha256=selection['original_generation_sha256'],
            source_bundle_sha256=selection['candidate_revision'], image_id=selection['image_id'],
            manifest_sha256=candidate.digest, generation_sha256=sha(generation.read_bytes()),
            migration_plan_sha256=selection['migration_plan_sha256'], plan_sha256=plan['plan_sha256'],
            compose_path=candidate.binding['compose'],
            compose_sha256=candidate.binding['files'][candidate.binding['compose']])
        new.private_write(path / 'complete.json', receipt)
        new.sync_directory(path)
        return receipt
    except Exception:
        # Always leave the original disk untouched. A failed clone is retained for inspection.
        try:
            if installed:
                candidate.call('candidate-stop', ['systemctl', 'stop', SERVICE], timeout=110)
            original.call('stop-cloned-dependencies', DOCKER + ['stop', '--time', '20',
                          *(selected[name] for name in BACKING)], timeout=100)
        finally:
            old.private_write(path / 'failed.json', {'state': 'requires-disk-rollback', 'automatic_replay': False})
            old.sync_directory(path)
        raise


def observe(new, selection, path, plan):
    if not path.exists() and not path.is_symlink():
        return {'state': 'not-submitted', 'guest_verified': False}
    need(document(secure_file(path / 'intent.json', private=True)) == plan, 'Candidate operation intent differs')
    if (path / 'failed.json').exists():
        return {'state': 'failed-preserved', 'guest_verified': False}
    if not (path / 'complete.json').exists():
        return {'state': 'unknown-preserved', 'guest_verified': False}
    receipt = document(secure_file(path / 'complete.json', private=True))
    need(receipt['plan_sha256'] == plan['plan_sha256'], 'Candidate completion does not bind this plan')
    manifest = path / 'runtime-service' / 'manifest.json'
    runtime = new.Runtime(manifest, receipt['manifest_sha256'])
    anchor = manifest.parent / 'container-generation.json'
    pinned(anchor, receipt['generation_sha256'], private=True)
    ready(runtime, new)
    attest_target(selection, metadata())
    return {'state': 'candidate-loopback-ready', 'guest_verified': True, 'receipt': receipt}


def ready(runtime, controller):
    checked_unit(runtime, controller, active=True)
    runtime.container_generation(runtime.inspect(running=True, record=False))
    closed_listener(runtime)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open('http://127.0.0.1:8000/accounts/login/', timeout=3) as response:
        need(response.status == 200, 'Loopback login readiness failed')


def original_operation(action, selection, raw, approved):
    need(approved == sha(raw), 'Review and pin the exact selection before original resume or readback')
    old_path = Path(selection['original_controller'])
    old = load_controller(old_path, pinned(old_path, selection['original_controller_sha256']))
    runtime = old.Runtime(selection['original_manifest'], selection['original_manifest_sha256'])
    if action == 'resume-original':
        checked_unit(runtime, old, active=False)
        closed_listener(runtime)
        cold_selection(runtime, selection)
        attest_target(selection, metadata(), original=True)
        runtime.backup_module().resume_original(runtime)
    runtime.backup_module().startup_allowed(runtime)
    anchor = runtime.manifest_path.parent / 'container-generation.json'
    pinned(anchor, selection['original_generation_sha256'], private=True)
    ready(runtime, old)
    attest_target(selection, metadata(), original=True)
    return {'state': 'original-loopback-ready', 'guest_verified': True,
            'manifest_sha256': runtime.digest, 'generation_sha256': selection['original_generation_sha256'],
            'image_id': runtime.data['services']['web']['image']}


def operation_plan(raw, selection, upstream_commit):
    return dict(scope='azd-santa-vm-candidate-stage-v1', candidate_revision=selection['candidate_revision'],
                upstream_commit=upstream_commit, image_id=selection['image_id'],
                plan_sha256=sha(raw), network_opened=False, azure_mutated=False)


def pack(source, output):
    source, output = Path(source), Path(output)
    inputs = {}
    for name in SOURCE_FILES:
        path = source / name
        need(path.is_file() and not path.is_symlink() and path.stat().st_size <= 262144,
             'Expected a bounded, reviewed candidate source tree')
        inputs[name] = path.read_bytes()
    output.mkdir(mode=0o700)
    for name, raw in inputs.items():
        write_bytes(output / name, raw)
    manifest = json.dumps({'scope': 'azd-santa-vm-candidate-source-v1',
                           'files': {name: {'sha256': sha(raw)} for name, raw in inputs.items()}},
                          sort_keys=True).encode()
    write_bytes(output / 'bundle.json', manifest)
    return {'candidate_revision': sha(manifest), 'files': len(inputs)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('pack', 'plan', 'apply', 'observe', 'resume-original', 'observe-original'))
    parser.add_argument('--selection')
    parser.add_argument('--source')
    parser.add_argument('--output')
    parser.add_argument('--plan-sha256')
    args = parser.parse_args()
    try:
        if args.action == 'pack':
            need(args.source and args.output and not args.selection and not args.plan_sha256,
                 'Select reviewed source and an absent bundle directory')
            print(json.dumps(pack(args.source, args.output), sort_keys=True))
            return
        need(args.selection and not args.source and not args.output, 'Select one private guest selection file')
        need(sys.flags.isolated and sys.platform == 'linux' and os.geteuid() == 0,
             'Use isolated Python as root on the selected Linux VM')
        os.umask(0o077)
        raw = secure_file(args.selection, private=True)
        selection = document(raw)
        need(selection['scope'] == 'azd-santa-vm-candidate-selection-v1'
             and selection['candidate_disk']['id'].lower() == selection['candidate_disk_id'].lower(),
             'Unexpected candidate selection')
        original = args.action in ('resume-original', 'observe-original')
        attest_target(selection, metadata(), original=original)
        if original:
            print(json.dumps(original_operation(args.action, selection, raw, args.plan_sha256), sort_keys=True))
            return
        old, new, policies, overlays = select(selection)
        plan = operation_plan(raw, selection, new.COMMIT)
        operation = selection.get('operation_id')
        if operation is not None:
            need(re.fullmatch(HEX, operation), 'Exact candidate operation ID required')
            work = ROOT / ('revision-runtime-' + operation)
        else:
            work = Path(selection['original_manifest']).parent.parent / ('candidate-' + selection['candidate_revision'])
        if args.action == 'plan':
            old.load_manifest(selection['original_manifest'], selection['original_manifest_sha256'])
            print(json.dumps(plan, sort_keys=True))
            return
        need(args.plan_sha256 == plan['plan_sha256'], 'Review and pin this exact plan before applying or observing')
        if args.action == 'observe':
            result = observe(new, selection, work, plan)
        else:
            need(not work.exists() and not work.is_symlink(), 'Existing candidate attempt requires Observe')
            original = old.Runtime(selection['original_manifest'], selection['original_manifest_sha256'])
            result = stage(old, new, original, plan, work, policies, overlays, selection)
        print(json.dumps(result, sort_keys=True))
    except Exception:
        parser.exit(1, 'Candidate runtime operation rejected or unknown. Preserve private evidence and observe or roll back.\n')


if __name__ == '__main__':
    main()
