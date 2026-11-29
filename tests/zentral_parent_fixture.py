"""Opt-in successor runworkers TERM qualification on a disposable Docker runner."""

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import select
import subprocess
import sys
import time

from rabbit_held_worker_fixture import PROVENANCE, read_json

SERVER = Path(__file__).resolve().parents[1] / 'experiments/server'
sys.path.insert(0, str(SERVER))

from cold_backup import _worker_markers
from prepare_database_roles import OUTPUT as ENTRYPOINT_SHA256
from prepare_zentral_eval import prepare
from runtime_service import WORKER_HASHES

SUCCESSOR = 'c6339b39dad38f4948c74f86c6174e0c330e2958'
OWNER = 'io.azd-santa.parent-fixture'
CAPTURE = 'santa-parent-output'
ROUTING_KEY = 'inventory_machine_snapshot'
TABLE = 'public.inventory_machinesnapshotcommit'
DOCKER = ['docker', '--host', 'unix:///var/run/docker.sock']
DEPENDENCIES = ('db', 'rabbitmq', 'redis', 'elastic')
ENV = {key: value for key, value in os.environ.items()
       if not key.startswith(('DOCKER_', 'COMPOSE_', 'GH_'))}

DB = """
import json, os, sys
from contextlib import closing
from psycopg2 import connect

def database():
    return closing(connect(host='db', dbname='zentral', user=os.environ['POSTGRES_USER'],
                           password=os.environ['POSTGRES_PASSWORD'], connect_timeout=3,
                           options='-c statement_timeout=3000'))
"""

HOLD = DB + """
with database() as db, db.cursor() as cursor:
    cursor.execute("SET LOCAL transaction_timeout = '30s'")
    cursor.execute("SET LOCAL idle_in_transaction_session_timeout = '25s'")
    cursor.execute(sys.argv[1])
    cursor.execute("SELECT pg_backend_pid(), current_user")
    pid, role = cursor.fetchone()
    assert role == 'zentral_runtime'
    print(pid, flush=True)
    assert sys.stdin.readline() == 'release\\n'
    db.rollback()
"""

BLOCKED = DB + f"""
with database() as db, db.cursor() as cursor:
    cursor.execute('''
        SELECT activity.pid
        FROM pg_stat_activity AS activity JOIN pg_locks AS locks ON activity.pid = locks.pid
        WHERE activity.datname = current_database() AND activity.usename = current_user
          AND activity.client_addr = %s::inet AND activity.wait_event_type = 'Lock'
          AND activity.query LIKE 'INSERT INTO "inventory_machinesnapshotcommit"%%'
          AND locks.relation = '{TABLE}'::regclass AND locks.mode = 'RowExclusiveLock'
          AND NOT locks.granted AND pg_blocking_pids(activity.pid) = ARRAY[%s]::int[]
    ''', (sys.argv[1], int(sys.argv[2])))
    print(json.dumps([row[0] for row in cursor.fetchall()]))
"""

COMMIT = DB + f"""
with database() as db, db.cursor() as cursor:
    cursor.execute('SELECT version FROM {TABLE} WHERE serial_number = %s', (sys.argv[1],))
    print(json.dumps([row[0] for row in cursor.fetchall()]))
"""

AMQP = """
import hashlib, json, os, sys
from pathlib import Path
import kombu
from kombu import Connection, Exchange, Producer, Queue, mixins

action, serial, capture, routing = sys.argv[1:]
with Connection(os.environ['ZENTRAL_QUEUE_URL'], connect_timeout=3) as connection:
    with connection.channel() as channel:
        events = Exchange('events', type='fanout', durable=True)
        output = Queue(capture, exchange=events, durable=True)(channel)
        if action == 'setup':
            output.declare()
            print(json.dumps(dict(kombu_version=kombu.__version__,
                kombu_mixins_sha256=hashlib.sha256(Path(mixins.__file__).read_bytes()).hexdigest())))
        elif action == 'publish':
            raw = Exchange('raw_events', type='direct', durable=True)
            Producer(channel).publish({'ms_tree': {
                'serial_number': serial, 'reference': serial,
                'source': {'module': 'zentral.contrib.munki', 'name': 'Munki'},
                'system_info': {'computer_name': 'synthetic-parent-fixture'},
            }}, exchange=raw, routing_key=routing, serializer='json',
                message_id=serial, retry=False)
        else:
            for expected in ('add_machine', 'inventory_heartbeat'):
                message = output.get(no_ack=False, accept=['json'])
                assert message is not None
                metadata = message.payload['_zentral']
                assert metadata['type'] == expected and metadata['machine_serial_number'] == serial
                message.ack()
            assert output.get(no_ack=False, accept=['json']) is None
"""

CHILD = """
from pathlib import Path
import sys

def descendants(pid):
    return [int(p) for p in Path(f'/proc/{pid}/task/{pid}/children').read_text().split()]

def argv(pid):
    return Path(f'/proc/{pid}/cmdline').read_bytes().rstrip(b'\\0').split(b'\\0')

parent = int(sys.argv[1])
assert argv(parent) == [b'python', b'server/manage.py', b'runworkers', b'preprocess worker']
forkserver, = [p for p in descendants(parent)
               if b'from multiprocessing.forkserver import main' in b' '.join(argv(p))]
child, = descendants(forkserver)
assert b'from multiprocessing.forkserver import main' in b' '.join(argv(child))
print(child)
"""


def require(condition):
    if not condition:
        raise ValueError('Fixture evidence mismatch')


def command(args, *, timeout=15, merge_stderr=False):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT if merge_stderr else subprocess.PIPE, text=True, timeout=timeout,
                          env=ENV).stdout.strip()


def docker(*args, timeout=15, merge_stderr=False):
    return command(DOCKER + list(args), timeout=timeout, merge_stderr=merge_stderr)


def wait_for(observe, seconds=45):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            value = observe()
            if value:
                return value
        except subprocess.CalledProcessError:
            pass  # Service readiness can race process startup.
        time.sleep(0.25)
    raise TimeoutError('Fixture readiness or evidence timed out')


def report(stage):
    print('SANTA_PARENT_STAGE ' + stage, flush=True)


class Stack:
    def __init__(self, source, workspace, image, *, celery=False):
        self.workspace = workspace
        self.config = workspace / 'compose.json'
        self.owner = secrets.token_hex(16)
        lock = read_json(SERVER / 'dependency-images.lock.json')
        prepare(source, image, lock, workspace, 'core-experiment')
        config = read_json(self.config)
        self.project = config['name']
        require(re.fullmatch(r'santa-zentral-eval-[0-9a-f]{12}', self.project))
        self.network = self.project + '_default'
        self.compose = DOCKER + ['compose', '-p', self.project, '-f', str(self.config)]
        services = config['services']
        app = services.pop('web')
        selected = 'celery' if celery else 'workers'
        services.pop('workers' if celery else 'celery')
        app.pop('ports')
        services['helper'] = {**app, 'entrypoint': ['python', '-c'], 'command': ['import time; time.sleep(600)']}
        if not celery:
            services['workers']['command'] = ['runworkers', 'preprocess worker']
        services[selected]['stop_grace_period'] = '30s'
        services['rabbitmq']['environment'] = {
            'RABBITMQ_SERVER_ADDITIONAL_ERL_ARGS': '+S 2:2 +SDcpu 1 +SDio 1',
            'RABBITMQ_CTL_ERL_ARGS': '+S 1:1 +SDcpu 1 +SDio 1',
        }
        services['elastic']['environment']['node.store.allow_mmap'] = 'false'
        services['elastic']['volumes'].remove('elasticsearch_snapshots:/mnt/azd-santa-snapshots')
        del services['elastic']['environment']['path.repo']
        del config['volumes']['elasticsearch_snapshots']
        config['networks'] = {'default': {'internal': True, 'labels': {OWNER: self.owner}}}
        for item in (*services.values(), *config['volumes'].values()):
            item['labels'] = {OWNER: self.owner}
        self.services = services
        self.volumes = {self.project + '_' + name for name in config['volumes']}
        self.config.write_text(json.dumps(config))

    def run(self, *args, timeout=30):
        return command(self.compose + list(args), timeout=timeout)

    def inventory(self):
        label = 'label=com.docker.compose.project=' + self.project
        return [docker(kind, 'ls', *flags, '--filter', label, '--format', field).splitlines()
                for kind, flags, field in [('container', ['--all', '--no-trunc'], '{{.ID}}'),
                                           ('network', ['--no-trunc'], '{{.ID}}'), ('volume', [], '{{.Name}}')]]

    def warm(self):
        require(not any(self.inventory()))
        require(self.network not in docker('network', 'ls', '--format', '{{.Name}}').splitlines())
        require(self.volumes.isdisjoint(docker('volume', 'ls', '--format', '{{.Name}}').splitlines()))

    def owned(self, kind, ref):
        row, = json.loads(docker(kind, 'inspect', ref))
        labels = row['Config']['Labels'] if kind == 'container' else row['Labels']
        require(labels.get(OWNER) == self.owner and labels.get('com.docker.compose.project') == self.project)
        return row

    def container(self, service):
        cid = self.run('ps', '-aq', service)
        require(re.fullmatch(r'[0-9a-f]{64}', cid))
        row = self.owned('container', cid)
        require(row['Config']['Labels']['com.docker.compose.service'] == service
                and not row['HostConfig']['Privileged'] and not row['HostConfig']['PortBindings']
                and row['Config']['Image'] == self.services[service]['image'])
        return row

    def cleanup(self):
        containers, networks, volumes = self.inventory()
        for cid in containers:
            self.owned('container', cid)
        for nid in networks:
            row = self.owned('network', nid)
            require(row['Name'] == self.network and set(row['Containers']) <= set(containers))
        for volume in volumes:
            require(volume in self.volumes)
            self.owned('volume', volume)
        if containers:
            docker('rm', '-f', '-v', *containers, timeout=45)
        for nid in networks:
            docker('network', 'rm', nid)
        for volume in volumes:
            docker('volume', 'rm', volume)

    def start(self):
        self.run('pull', *DEPENDENCIES, timeout=240)
        self.run('up', '-d', '--no-deps', '--pull', 'never', *DEPENDENCIES, 'helper')
        for service in (*DEPENDENCIES, 'helper'):
            self.container(service)
        db = self.container('db')['Id']
        broker = self.container('rabbitmq')['Id']
        helper = self.container('helper')['Id']
        wait_for(lambda: docker('exec', db, 'pg_isready', '-h', 'db', '-U', 'zentral_owner', '-d', 'zentral'))
        def broker_ready():
            docker('exec', broker, 'rabbitmq-diagnostics', '-q', 'check_running')
            return True

        wait_for(broker_ready)
        redis = self.container('redis')['Id']
        wait_for(lambda: docker('exec', redis, 'redis-cli', 'PING') == 'PONG')
        wait_for(lambda: docker('exec', helper, 'python', '-c',
                               "import urllib.request; print(urllib.request.urlopen("
                               "'http://elastic:9200/_cluster/health',timeout=3).status)") == '200')
        return broker, helper

    def initialize(self):
        output = self.workspace / 'initialization'
        output.mkdir(mode=0o700)
        # The maintained initializer requires a root-owned 0600 input. Copy the
        # runner-owned bind into the one-off container, leaving the host file private.
        initialize = (
            'install -m 0600 /run/azd-runtime-input.env /run/azd-runtime.env && '
            'exec python server/manage.py operator_database initialize '
            '--runtime-env-file /run/azd-runtime.env --receipt /run/azd-db-init/attempt.json'
        )
        self.run('run', '--rm', '--no-deps', '--pull', 'never', '-T', '--user', '0',
                 '--env-from-file', str(self.workspace / 'migration.env'),
                 '--volume', str(self.workspace / 'runtime.env') + ':/run/azd-runtime-input.env:ro',
                 '--volume', str(output) + ':/run/azd-db-init:rw',
                 '--entrypoint', '/bin/sh', 'helper', '-ec', initialize, timeout=360)
        # The database initializer writes its private receipt as container root.
        receipt = self.run('run', '--rm', '--no-deps', '--pull', 'never', '-T', '--user', '0',
                           '--volume', str(output) + ':/run/azd-db-init:ro', '--entrypoint', 'cat',
                           'helper', '/run/azd-db-init/attempt.json.complete')
        require(json.loads(receipt)['state'] == 'runtime-role-checked')


def with_lock(helper, hold_callback, *, lock_sql=f'LOCK TABLE {TABLE} IN SHARE MODE NOWAIT'):
    argv = DOCKER + ['exec', '-i', helper, 'python', '-u', '-c', HOLD, lock_sql]
    with subprocess.Popen(argv, env=ENV, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True) as holder:
        try:
            require(bool(select.select([holder.stdout], [], [], 6)[0]))
            pid = int(holder.stdout.readline())
            require(pid > 0)
            result = hold_callback(pid)
            holder.stdin.write('release\n')
            holder.stdin.flush()
            require(holder.wait(timeout=3) == 0)
            return result
        finally:
            holder.stdin.close()
            if holder.poll() is None:
                holder.kill()
                holder.wait(timeout=3)


def qualify(stack, approved):
    report('dependencies')
    broker, helper = stack.start()
    hashes = {'docker-entrypoint.py': ENTRYPOINT_SHA256,
              'server/azd_santa_database_roles.py':
                  hashlib.sha256((SERVER / 'database_roles.py').read_bytes()).hexdigest(),
              **{'server/' + path: digest for path, digest in WORKER_HASHES.items()}}
    probe = ("import hashlib, json; from pathlib import Path; "
             f"print(json.dumps({{p: hashlib.sha256(Path('/zentral', p).read_bytes()).hexdigest() "
             f"for p in {list(hashes)!r}}}))")
    require(json.loads(docker('exec', helper, 'python', '-I', '-S', '-c', probe)) == hashes)
    report('database-initialization')
    stack.initialize()
    serial = secrets.token_hex(12).upper()

    def amqp(action):
        return docker('exec', helper, 'python', '-c', AMQP, action, serial, CAPTURE, ROUTING_KEY, timeout=8)

    def queues():
        rows = docker('exec', broker, 'rabbitmqctl', '-q', '--formatter=json', 'list_queues',
                      '-p', '/', 'name', 'messages_ready', 'messages_unacknowledged', 'consumers', timeout=5)
        return {row['name']: (row['messages_ready'], row['messages_unacknowledged'], row['consumers'])
                for row in json.loads(rows)}

    report('worker-readiness')
    require(json.loads(amqp('setup')) == approved['kombu'])
    stack.run('up', '-d', '--no-deps', '--pull', 'never', 'workers')
    worker = stack.container('workers')
    cid = worker['Id']
    require(worker['Image'] == approved['image_id'])
    started = worker['State']['StartedAt']
    ip = worker['NetworkSettings']['Networks'][stack.network]['IPAddress']
    require(ip and worker['State']['Running'])

    def logs():
        return docker('logs', '--since', started, '--timestamps', cid, timeout=4)

    wait_for(lambda: queues().get(ROUTING_KEY) == (0, 0, 1))
    start, _ = _worker_markers(logs(), WORKER_HASHES, completed=False)
    child = int(docker('exec', cid, 'python', '-I', '-S', '-c', CHILD, str(start['parent_pid'])))
    require(child > 1 and child != start['parent_pid'])

    def hold(holder):
        def blocked():
            return json.loads(docker('exec', helper, 'python', '-c', BLOCKED, ip, str(holder), timeout=4))

        report('callback-entry')
        amqp('publish')
        pids = wait_for(blocked, seconds=7)
        require(len(pids) == 1 and pids[0] != holder)
        before = queues()
        require(before[ROUTING_KEY] == (0, 1, 1) and before[CAPTURE] == (0, 0, 0))
        require(blocked() == pids)
        report('term-under-lock')
        sent = time.monotonic()
        require(docker('kill', '--signal=TERM', cid, timeout=4) == cid)
        after = queues()
        require(after[ROUTING_KEY] == (0, 1, 1) and after[CAPTURE] == (0, 0, 0))
        require(blocked() == pids and time.monotonic() - sent < 10)

    with_lock(helper, hold)
    report('parent-join-and-broker-outcome')
    require(docker('wait', cid, timeout=25) == '0')
    stopped = stack.container('workers')['State']
    require(stopped['StartedAt'] == started and stopped['Status'] == 'exited'
            and stopped['ExitCode'] == 0 and stopped['Pid'] == 0 and not stopped['OOMKilled'])
    final_start, clean = _worker_markers(logs(), WORKER_HASHES, completed=True)
    require(final_start == start and clean['children'] == [{'pid': child, 'exit_code': 0, 'clean': True}])
    require(json.loads(docker('exec', helper, 'python', '-c', COMMIT, serial)) == [1])
    final = queues()
    require(final[ROUTING_KEY] == (0, 0, 0) and final[CAPTURE] == (2, 0, 0))
    amqp('verify')
    require(queues()[CAPTURE] == (0, 0, 0))
    return dict(image=approved['image_id'], upstream=SUCCESSOR, hashes=WORKER_HASHES, kombu=approved['kombu'],
                blocked_before_and_after_term=True, child_exit=0, parent_exit=0, commit_version=1,
                input_before_and_after_term=[0, 1], input_after_exit=[0, 0],
                events=['add_machine', 'inventory_heartbeat'])


def main(*, celery=False, crash=False):
    os.umask(0o077)
    approved = read_json(PROVENANCE)
    image = approved['image_id']
    report('image-and-namespace')
    row, = json.loads(docker('image', 'inspect', image))
    require(row['Id'] == image and row['Os'] == 'linux' and row['Architecture'] == 'amd64'
            and row['Config']['Labels']['org.opencontainers.image.revision'] == SUCCESSOR
            and row['Config']['Entrypoint'] == ['/usr/bin/tini', '--', '/zentral/docker-entrypoint.py'])
    source, workspace = map(Path, sys.argv[1:])
    stack = Stack(source, workspace, image, celery=celery)
    stack.warm()
    try:
        if celery:
            from zentral_celery_fixture import qualify_celery

            result = qualify_celery(stack, approved, crash=crash)
        else:
            result = qualify(stack, approved)
    finally:
        report('ownership-checked-cleanup')
        stack.cleanup()
    receipt = 'SANTA_CELERY_RECEIPT' if celery else 'SANTA_PARENT_RECEIPT'
    print(receipt + ' ' + json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    try:
        crash = sys.argv[1:2] == ['--celery-crash']
        celery = crash or sys.argv[1:2] == ['--celery']
        if celery:
            del sys.argv[1]
        main(celery=celery, crash=crash)
    except Exception as error:
        print('SANTA_PARENT_FAILED ' + type(error).__name__, file=sys.stderr)
        raise SystemExit(1) from None
