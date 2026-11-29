"""Hosted end-to-end fixture using the exact native producer and reader inputs."""
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import subprocess
import sys
import time

from metadata_probe import checked, fixture
from physical_quarantine import EXACT, HISTORICAL
from physical_recipient import exercise as exercise_portable_recipient

PYTHON = '/usr/bin/python3'
UNIT = Path('/etc/systemd/system/azd-santa-runtime.service')
DOCKER = ['docker', '--host', 'unix:///var/run/docker.sock']
MAXIMUM = 512 * 1024**2
ELASTIC_UID = 1000


def run(argv, *, seconds=180, data=None):
    return subprocess.run(argv, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          input=data, timeout=seconds).stdout


def read(path):
    return json.loads(path.read_bytes())


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def stage(name):
    print(name, flush=True)


def linked_capture(control, output, manifest, before, public, target):
    request_file = control / 'backup-request.json'
    request = read(request_file)
    request_sha = sha(request_file)
    operation_id = request['operation_id']
    assert re.fullmatch('[a-f0-9]{32}', operation_id)
    operation = control / ('backup-' + operation_id)
    native_file = operation / 'snapshot/native-complete.json'
    native, selection = read(native_file), read(operation / 'capture-selection.json')
    maintenance = read(operation / 'maintenance-complete.json')
    receipt_file = output / 'complete.json'
    receipt = read(receipt_file)
    generation = control / 'container-generation.json'
    assert request['destination'] == str(output) and request['target'] == target
    assert request['manifest_sha256'] == sha(manifest)
    assert request['backup_program_sha256'] == selection['backup_program_sha256'] == EXACT
    assert read(generation)['container_ids'] == selection['containers'] == before
    assert native['plan']['operation_id'] == operation_id and native['state'] == 'SUCCESS'
    assert native['failed_shards'] == 0 and native['include_global_state'] is True
    assert native['plan']['binding_sha256'] == receipt['maintenance_sha256'] == request_sha
    assert selection['native_snapshot']['sha256'] == sha(native_file)
    assert sha(generation) == request['generation_sha256'] == receipt['generation_sha256']
    assert sha(public) == request['recipient_sha256'] == receipt['recipient_sha256']
    assert maintenance == dict(request_sha256=request_sha, generation_sha256=sha(generation),
                               ciphertext_receipt_sha256=sha(receipt_file))
    encrypted = output / 'backup.sealed'
    assert sha(encrypted) == receipt['ciphertext_sha256']
    assert 0 < encrypted.stat().st_size == receipt['ciphertext_bytes'] <= MAXIMUM
    return receipt, native


def restore_search(elastic, scratch, quarantined, compatibility, captured, source_image, owner,
                   source_api, baseline):
    reference, image = source_image
    assert compatibility['images']['elastic'] == {'reference': reference, 'id': image}
    assert compatibility['native_snapshot'] == captured
    plan = captured['plan']
    repository = quarantined / 'elasticsearch_snapshot_repository'
    # Only this validated subtree is exposed to the unprivileged node. Its
    # parent stays root-private and the node receives a read-only bind.
    for path in (repository, *repository.rglob('*')):
        assert not path.is_symlink() and path.stat().st_gid == 0
        path.chmod(0o750 if path.is_dir() else 0o640)
    with elastic.elastic(scratch, repository, restored=True, image=image, location=plan['location'],
                         uid=ELASTIC_UID, owner=owner, docker=DOCKER) as target_api:
        stage('Started the exact Elasticsearch source image in an isolated clean target')
        elastic.restore_selected(target_api, plan, plan['location'], expected=captured)
        assert elastic.check_events(target_api) == baseline
        stage('Restored the seeded index from the exact selected snapshot and matched its alias and documents')
        result = target_api('DELETE', f'/{elastic.INDEX}/_doc/allowed?refresh=true')
        assert result['result'] == 'deleted'
        assert target_api('GET', f'/{elastic.INDEX}/_doc/allowed') is None
        assert source_api('GET', '/')['cluster_uuid'] == plan['cluster_uuid']
        assert elastic.check_events(source_api) == baseline
        stage('Target-only Elasticsearch deletion left the original source documents intact')


def project_cleanup(rehearsal, config, staged_digest):
    assert sha(config) == staged_digest
    project = read(config)['name']
    assert re.fullmatch('santa-zentral-eval-[a-f0-9]{12}', project)
    run(rehearsal.compose(config) + ['down', '--volumes', '--timeout', '45'], seconds=160)


class RestoreTarget:
    def __init__(self, owner):
        self.label = 'io.azd-santa.synthetic-restore=' + owner
        self.volume = 'santa-physical-' + owner
        self.container = self.volume + '-db'
        self.created = False

    def volumes(self):
        return run(DOCKER + ['volume', 'ls', '--format', '{{.Name}}']).decode().splitlines()

    def volume_owned(self):
        row, = json.loads(run(DOCKER + ['volume', 'inspect', self.volume]))
        return (row['Name'] == self.volume and row['Driver'] == 'local' and not row['Options']
                and row['Labels'] == dict([self.label.split('=', 1)]))

    def copy_and_start(self, image, pgdata, quarantine, socket):
        assert self.volume not in self.volumes()
        run(DOCKER + ['volume', 'create', '--label', self.label, self.volume])
        self.created = True
        assert self.volume_owned()
        mount = f'type=volume,source={self.volume},target=/var/lib/postgresql,volume-nocopy'
        options = ['--network', 'none', '--pull', 'never', '--label', self.label, '--mount', mount]
        run(DOCKER + ['run', '--rm', '--read-only', *options,
                      '--mount', f'type=bind,source={quarantine},target=/quarantined,readonly',
                      '--entrypoint', '/bin/bash', image, '-euc', '''
            export LC_ALL=C
            test -z "$(ls -A /var/lib/postgresql)"
            cp -R --no-preserve=ownership /quarantined/. /var/lib/postgresql/
            chown -R postgres:postgres /var/lib/postgresql
            test ! -e "$1/postmaster.pid"
            pg_controldata "$1" | grep -Ex 'Database cluster state:[[:space:]]+shut down'
        ''', 'copy', pgdata])
        run(DOCKER + ['run', '--detach', '--name', self.container, *options,
                      '--mount', f'type=bind,source={socket},target=/fixture-socket',
                      '--user', 'postgres', '--entrypoint', 'postgres', image,
                      '-D', pgdata, '-c', 'listen_addresses=', '-c', 'unix_socket_directories=/fixture-socket'])
        row, = json.loads(run(DOCKER + ['inspect', self.container]))
        assert row['Image'] == image and row['HostConfig']['NetworkMode'] == 'none'
        until = time.monotonic() + 45
        while time.monotonic() < until:
            ready = subprocess.run(DOCKER + ['exec', self.container, 'pg_isready', '-q',
                                              '-h', '/fixture-socket', '-U', 'zentral_runtime', '-d', 'zentral'],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
            if ready.returncode == 0:
                return
            time.sleep(1)
        raise RuntimeError('Physical PostgreSQL startup')

    def clean(self):
        if not self.created:
            return
        names = run(DOCKER + ['ps', '-a', '--format', '{{.Names}}']).decode().splitlines()
        if self.container in names:
            row, = json.loads(run(DOCKER + ['inspect', self.container]))
            assert row['Config']['Labels'][self.label.split('=')[0]] == self.label.split('=')[1]
            run(DOCKER + ['rm', '-f', row['Id']])
        assert self.volume_owned()
        run(DOCKER + ['volume', 'rm', self.volume])


def evidence(control):
    for path in sorted(control.glob('attempt-*/failure.json')):
        value = read(path)
        phase, error = value['phase'], value['error_type']
        if re.fullmatch(r'[a-z0-9-]{1,48}', phase) and re.fullmatch(r'[A-Za-z]{1,48}', error):
            stage(f'Runtime phase {phase} failed with {error}')
    for path in sorted(control.glob('backup-*/*.json')):
        if not (re.fullmatch(r'stage-\d+\.json', path.name) or path.name in ('failed.json', 'maintenance-failed.json')):
            continue
        value = read(path)
        label = value.get('stage', '')
        if re.fullmatch(r'[a-z0-9-]{1,48}', label):
            stage('Native producer stage ' + label + (' failed' if 'failed' in path.name else ''))


def proof(repo, pinned, archive, runtime, scratch, netns, namespace_id, owner):
    sys.path.insert(0, str(pinned / 'experiments/zentral-forward'))
    import rehearse
    from prepare import render, unpack

    scope = fixture(pinned / 'experiments/zentral-forward/capture_rehearsal.py')
    target = scope['TARGET']
    assert rehearse.BASE['commit'] == '88e67b3ce49033aab028029937a6e14f7c489073'
    assert rehearse.DOCKER == DOCKER
    assert not UNIT.exists() and not UNIT.is_symlink()
    source = runtime.parent / 'source'
    source.mkdir(mode=0o700)
    for name in ('runtime_service.py', 'cold_backup.py', 'native_snapshot.py', 'worker_lifecycle.py',
                 'prepare_zentral_eval.py', 'test_live_zentral.py'):
        shutil.copyfile(rehearse.SERVER / name, source / name)
    checked(source / 'cold_backup.py', EXACT)
    reader_server = repo / 'experiments/server'
    assert HISTORICAL in (reader_server / 'restore_quarantine.py').read_text()
    prepared = scratch / 'build'
    prepared.mkdir(mode=0o700)
    upstream = unpack(archive, rehearse.BASE, prepared)
    render(upstream, rehearse.SERVER)
    image = rehearse.build(prepared, rehearse.BASE)
    stage('Built and verified the pinned baseline image')
    config = runtime / 'compose.json'
    control = runtime / 'runtime-service'
    expected_unit = None
    staged_digest = None
    relay = None
    restored = RestoreTarget(owner)
    try:
        rehearse.stage_runtime.stage(upstream, rehearse.SERVER / 'dependency-images.lock.json',
                                     runtime, image, https_origin=rehearse.ORIGIN)
        # The pinned stage writes Compose before checking namespace collisions.
        # Only a completed stage authorizes teardown on this disposable runner.
        staged_digest = sha(config)
        stage('Staged the synthetic runtime')
        run(rehearse.manage(config, 'operator_security_store', 'fresh'))
        run(rehearse.manage(config, 'shell', '--no-imports', '-c', rehearse.SEED))
        run(rehearse.compose(config) + ['create', '--no-build', '--no-recreate', '--pull', 'never', *rehearse.APPS])
        controller = [PYTHON, '-I', str(source / 'runtime_service.py')]
        policies = {'policy': 'operator_mfa.py', 'recovery': 'operator_recovery.py', 'sealed': 'sealed_setup.py',
                    'admission': 'santa_admission.py'}
        arguments = [part for key, name in policies.items()
                     for part in ('--' + key + '-sha256', sha(rehearse.SERVER / name))]
        run(controller + ['prepare', '--compose', str(config), '--destination', str(control), *arguments])
        manifest = control / 'manifest.json'
        selected = ['--manifest', str(manifest), '--sha256', sha(manifest)]
        run(controller + ['admission-bind-fresh', *selected])
        expected_unit = run(controller + ['unit', *selected])
        run(controller + ['install', *selected], seconds=60)
        before = rehearse.ids(config, (*rehearse.APPS, *rehearse.DEP))
        assert len(set(before.values())) == 7 and all(re.fullmatch('[a-f0-9]{64}', cid) for cid in before.values())
        relay = subprocess.Popen(['nsenter', '--net=' + netns, PYTHON, '-IB',
                                  str(Path(__file__).with_name('physical_readiness.py')),
                                  before['web'], namespace_id], stdout=subprocess.PIPE)
        assert select.select([relay.stdout], [], [], 10)[0] and relay.stdout.readline() == b'ready\n'
        stage('Starting the exact unit with the fixture-local Docker readiness relay')
        run(['systemctl', 'start', UNIT.name], seconds=430)
        rehearse.readiness()
        assert rehearse.ids(config, before) == before
        stage('Started the unchanged unit with the isolated fixture drop-in')

        key, public, output = (scratch / name for name in ('recipient.pem', 'recipient.der', 'capture'))
        run(['openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:3072', '-out', str(key)])
        run(['openssl', 'pkey', '-in', str(key), '-pubout', '-outform', 'DER', '-out', str(public)])
        backup = ['backup', *selected, '--vm-id', target['VmId'], '--vm-instance-id', target['VmInstanceId'],
                  '--recipient-public-der', str(public), '--destination', str(output),
                  '--maximum-bytes', str(MAXIMUM), '--seconds', '900']

        def caller(label, private_tmp, args, seconds):
            guard = scratch / 'physical_namespace.sh'
            probe = scratch / 'metadata_probe.py'
            return subprocess.run(['systemd-run', '--wait', '--collect', '--quiet',
                '--unit=santa-physical-' + owner + '-' + label, '-p', 'Type=oneshot',
                '-p', f'TimeoutStartSec={seconds}', '-p', 'UMask=0077', '-p', 'ProtectHome=true',
                '-p', 'PrivateTmp=' + private_tmp, '-p', 'NetworkNamespacePath=' + netns,
                '/usr/bin/env', '-i', 'PATH=/usr/sbin:/usr/bin:/sbin:/bin', '/bin/bash',
                str(guard), namespace_id, str(probe), str(scratch), *controller, *args],
                capture_output=True, timeout=seconds + 20, check=False).returncode

        assert caller('empty', 'false', backup, 180) == 1
        failed, = control.glob('backup-caller-*/failed.json')
        assert read(failed)['stage'] == 'search-inventory'
        assert not (control / 'backup-request.json').exists() and rehearse.ids(config, before) == before
        stage('Unindexed fixture rejected before reserving or stopping the source')
        rehearse.santa.run(config, runtime / 'seeded-fixture.json', True)
        until = time.monotonic() + 60
        while True:
            count = run(rehearse.compose(config) + ['exec', '-T', 'web', 'python', '-I', '-S', '-c',
                "import json,urllib.request; print(len(json.load(urllib.request.urlopen("
                "'http://elastic:9200/_cat/indices?format=json',timeout=3))))"]).strip()
            if int(count) > 0:
                break
            assert time.monotonic() < until
            time.sleep(2)
        db, = json.loads(run(DOCKER + ['inspect', before['db']]))
        pg_image = db['Image']
        pg_ref = read(rehearse.SERVER / 'dependency-images.lock.json')['postgres']
        assert db['Config']['Image'] == pg_ref
        assert pg_image == run(DOCKER + ['image', 'inspect', '--format', '{{.Id}}', pg_ref]).decode().strip()
        pgdata = dict(entry.split('=', 1) for entry in db['Config']['Env'])['PGDATA']
        assert re.fullmatch('/var/lib/postgresql/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+', pgdata)
        source_mount, = [item for item in db['Mounts'] if item['Destination'] == '/var/lib/postgresql']
        assert source_mount['Type'] == 'volume' and source_mount['Name'] != restored.volume

        census_module = (reader_server / 'restore_census.py').read_text()
        census_script = Path(__file__).with_name('physical_census.py').read_text()
        census_key = os.urandom(32)

        def census(mode, command):
            script = ("import sys, types; m = types.ModuleType('restore_census'); sys.modules[m.__name__] = m;"
                      f"exec(compile({census_module!r}, 'restore_census.py', 'exec'), m.__dict__);"
                      f"sys.argv = ['fixture', {mode!r}]; exec(compile({census_script!r}, 'fixture', 'exec'))")
            result = run(command + ['server/manage.py', 'shell', '--no-imports', '-c', script],
                         data=census_key)
            fingerprint, = re.findall(rb'^FINGERPRINT=([a-f0-9]{64})$', result, re.MULTILINE)
            return fingerprint

        source_command = DOCKER + ['exec', '-i', before['web'], 'python']
        baseline = census('source', source_command)
        stage('Collected the fresh restricted-role census before capture')
        sys.path[:0] = [str(repo / 'tests'), str(reader_server)]
        import elastic_restore_fixture as elastic
        import physical_fresh_stores as fresh

        locks = read(rehearse.SERVER / 'dependency-images.lock.json')
        stores = {'redis': ('redis_data', '/data', fresh.redis.inventory),
                  'rabbitmq': ('rabbitmq_data', '/var/lib/rabbitmq', fresh.rabbit.inventory)}
        images, paths = {}, {}
        for service, (_, destination, _) in stores.items():
            images[service], paths[service] = fresh.source_store(
                DOCKER, run, before[service], locks[service], destination)
        assert len(set(paths.values())) == len(stores)
        identity_command = source_command + ['server/manage.py', 'shell', '--no-imports', '-c', fresh.REDIS_IDENTITY]
        old_identity, old_generation = json.loads(run(identity_command))
        assert re.fullmatch('[a-f0-9]{64}', old_identity) and re.fullmatch('[a-f0-9]{32}', old_generation)
        broker_env = dict(entry.split('=', 1) for entry in
                          fresh.inspect(DOCKER, run, before['rabbitmq'])['Config']['Env'])
        old_user, old_password = (broker_env['RABBITMQ_DEFAULT_USER'], broker_env['RABBITMQ_DEFAULT_PASS'])
        broker_auth = DOCKER + ['exec', before['rabbitmq'], 'rabbitmqctl', '-q',
                                'authenticate_user', old_user, old_password]
        run(broker_auth)
        del broker_env

        search, = json.loads(run(DOCKER + ['inspect', before['elastic']]))
        search_ref = read(rehearse.SERVER / 'dependency-images.lock.json')['elasticsearch']
        assert search['Config']['Image'] == search_ref
        search_id = run(DOCKER + ['image', 'inspect', '--format', '{{.Id}}', search_ref]).decode().strip()
        assert search['Image'] == search_id
        search_api = elastic.elastic_api(DOCKER, before['elastic'])
        search_baseline = elastic.seed_events(search_api)
        search_inventory = search_api('GET', elastic.native.INDICES_PATH)
        search_info = search_api('GET', '/')
        stage('Recorded the source Elasticsearch inventory, fixture alias and two seeded documents')
        assert caller('capture', 'true', backup, 1070) == 0
        receipt, native = linked_capture(control, output, manifest, before, public, target)
        plan = native['plan']
        assert (plan['cluster_uuid'], plan['version']) == (search_info['cluster_uuid'], search_info['version']['number'])
        elastic.native.inventory_matches(search_inventory, plan)
        stage('Verified native capture, generation, request, recipient and ciphertext readback')
        cold_files = {}
        for service, (_, _, inventory) in stores.items():
            assert fresh.inspect(DOCKER, run, before[service])['State']['Status'] == 'exited'
            cold_files[service] = inventory(paths[service])
        assert caller('resume', 'false', ['backup-resume', *selected], 485) == 0
        rehearse.readiness()
        assert rehearse.ids(config, before) == before
        resumed_identity, resumed_generation = json.loads(run(identity_command))
        # The pinned controller rotates the admission fence on each startup.
        assert resumed_identity == old_identity and resumed_generation != old_generation
        assert re.fullmatch('[a-f0-9]{32}', resumed_generation)
        stage('Resumed the original seven container IDs with a reconciled admission fence')

        producer = source / 'cold_backup.py'
        run([PYTHON, '-B', str(Path(__file__).with_name('physical_quarantine.py')), 'reject',
             str(reader_server), str(producer), str(scratch), receipt['ciphertext_sha256'],
             str(receipt['ciphertext_bytes'])], seconds=360)
        stage('Historical reader rejected at the producer pin')
        exercise_portable_recipient(reader_server, producer, scratch, receipt, stage)
        quarantined = scratch / 'quarantine/contents'
        compatibility = read(quarantined / 'backup/compatibility.json')
        assert compatibility['images']['db'] == {'reference': pg_ref, 'id': pg_image}
        socket = scratch / 'socket'
        socket.mkdir()
        socket.chmod(0o1777)
        restored.copy_and_start(pg_image, pgdata, quarantined / 'volumes/postgres_data', socket)
        stage('Started the verified physical copy on a private socket with Docker network none')
        target_command = DOCKER + ['run', '--rm', '-i', '--network', 'none', '--pull', 'never',
            '--env-file', str(runtime / 'runtime.env'), '-e', 'ZENTRAL_CONF_DIR=/zentral-eval-conf',
            '--mount', f'type=bind,source={runtime / "conf"},target=/zentral-eval-conf,readonly',
            '--mount', f'type=bind,source={socket},target=/fixture-socket,readonly', '--entrypoint', 'python', image]
        assert census('restored', target_command) == baseline
        stage('Fresh restored census and seeded row matched the pre-capture source')
        assert census('mutated', target_command) != baseline
        census('source', source_command)
        stage('Target-only mutation changed the census and the source seed stayed intact')
        restore_search(elastic, scratch, quarantined, compatibility, native, (search_ref, search_id),
                       owner, search_api, search_baseline)
        for service, (volume, _, inventory) in stores.items():
            assert compatibility['images'][service] == images[service]
            assert compatibility['volumes'][volume] == str(paths[service])
            assert inventory(quarantined / 'volumes' / volume) == cold_files[service]
        stage('Matched quarantined Redis AOF and RabbitMQ files byte-for-byte with stopped source volumes')
        fresh_cookie = fresh.exercise(DOCKER, run, stage, scratch, images, old_identity, old_generation,
                                      old_user, old_password, repo.stat().st_uid)
        assert fresh_cookie != cold_files['rabbitmq'][fresh.rabbit.COOKIE]
        for service, (volume, _, inventory) in stores.items():
            assert inventory(quarantined / 'volumes' / volume) == cold_files[service]
        stage('Fresh isolated stores left captured history intact and RabbitMQ used a new cookie')
        assert json.loads(run(identity_command)) == [resumed_identity, resumed_generation]
        run(broker_auth)
        census('source', source_command)
        assert elastic.check_events(search_api) == search_baseline
        rehearse.readiness()
        assert rehearse.ids(config, before) == before
        stage('Verified original runtime readiness, store identities, seeded row and documents')
    finally:
        if relay is not None:
            relay.terminate()
            relay.wait(timeout=10)
            relay.stdout.close()
        evidence(control)
        try:
            restored.clean()
        finally:
            if UNIT.exists() or UNIT.is_symlink():
                assert not UNIT.is_symlink() and expected_unit is not None and UNIT.read_bytes() == expected_unit
                run(['systemctl', 'stop', UNIT.name], seconds=1080)
                UNIT.unlink()
                run(['systemctl', 'daemon-reload'])
            if staged_digest is not None:
                project_cleanup(rehearse, config, staged_digest)


if __name__ == '__main__':
    args = sys.argv[1:]
    repo, pinned, archive, runtime, scratch = map(Path, args[:5])
    # Only named checkpoints and safe producer stages go to Actions logs.
    with (scratch / 'fixture.log').open('w') as log:
        original = os.dup(1)
        os.dup2(log.fileno(), 1)
        os.dup2(log.fileno(), 2)
        try:
            # Keep the reporting descriptor out of child processes.
            def stage(name):
                os.write(original, (name + '\n').encode())
            proof(repo, pinned, archive, runtime, scratch, *args[5:])
        except Exception as error:
            stage('Fixture stopped with ' + type(error).__name__)
            raise
        finally:
            os.close(original)
