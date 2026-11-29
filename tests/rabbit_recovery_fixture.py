"""Prove drained RabbitMQ state stays inert across the sealed recovery fixture."""

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time

SERVER = Path(__file__).resolve().parents[1] / 'experiments/server'
IMAGE = json.loads((SERVER / 'dependency-images.lock.json').read_text(encoding='utf-8'))['rabbitmq']
OLD_USER = 'santa-historical-broker'
NEW_USER = 'santa-fresh-broker'
VHOST = 'santa-historical'
QUEUE = 'historical-santa-worker'
COOKIE = '.erlang.cookie'
OWNER_LABEL = 'io.azd-santa.rabbit-fixture'


def container_absent(result, reference):
    return result.returncode != 0 and result.stderr.strip() in {
        f'Error: No such container: {reference}',
        f'Error response from daemon: No such container: {reference}',
    }


def owned_container_id(name, owner, docker=None):
    docker = docker or ['docker']
    details = subprocess.run(
        docker + ['container', 'inspect', '--format', '{{.Id}} {{index .Config.Labels "' + OWNER_LABEL + '"}}', name],
        capture_output=True, text=True, timeout=15)
    if container_absent(details, name):
        return
    details.check_returncode()
    container_id, _, label = details.stdout.strip().partition(' ')
    if label != owner or not re.fullmatch(r'[a-f0-9]{64}', container_id):
        raise RuntimeError(f'Fixture does not own container {name}')
    return container_id


def remove_container(name, owner, docker=None):
    docker = docker or ['docker']
    container_id = owned_container_id(name, owner, docker)
    if container_id is None:
        return
    removed = subprocess.run(docker + ['rm', '-f', '-v', container_id], capture_output=True,
                             text=True, timeout=15)
    if not container_absent(removed, container_id):
        removed.check_returncode()


@contextmanager
def broker(root, data, suffix, user, password, *, image=IMAGE, docker=None, hostname='rabbitmq', uid=None):
    docker = docker or ['docker']
    assert re.fullmatch(r'(?:rabbitmq@)?sha256:[a-f0-9]{64}', image)
    data.mkdir(mode=0o700)
    if uid is None:
        uid = os.getuid()
    else:
        assert uid > 0
        os.chown(data, uid, 0)
    name = 'ci' + root.name + '-rabbit-' + suffix
    owner = secrets.token_hex(16)
    environment = {**os.environ, 'RABBITMQ_DEFAULT_USER': user, 'RABBITMQ_DEFAULT_PASS': password}
    container_id = None

    def ctl(*args, check=True, timeout=20):
        return subprocess.run(docker + ['exec', container_id, 'rabbitmqctl', '-q', *args],
                              capture_output=True, text=True, check=check, timeout=timeout)

    try:
        subprocess.run(docker + ['run', '--detach', '--pull=never', '--name', name,
                        '--label', f'{OWNER_LABEL}={owner}', '--network', 'none',
                        '--hostname', hostname, '--add-host', hostname + ':127.0.0.1',
                        '--memory', '512m', '--cpus', '2', '--pids-limit', '192',
                        '--user', f'{uid}:0', '--mount', f'type=bind,source={data},target=/var/lib/rabbitmq',
                        '--env', 'HOME=/var/lib/rabbitmq', '--env', 'RABBITMQ_DEFAULT_USER', '--env', 'RABBITMQ_DEFAULT_PASS',
                        '--env', 'RABBITMQ_SERVER_ADDITIONAL_ERL_ARGS=+S 2:2 +SDcpu 1 +SDio 1',
                        '--env', 'RABBITMQ_CTL_ERL_ARGS=+S 1:1 +SDcpu 1 +SDio 1', image],
                       env=environment, check=True, capture_output=True, timeout=30)
        container_id = owned_container_id(name, owner, docker)
        if container_id is None:
            raise RuntimeError('Synthetic RabbitMQ container disappeared before readiness')
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            readiness = subprocess.run(docker + ['exec', container_id, 'rabbitmq-diagnostics', '-q', 'check_running'],
                                       capture_output=True, text=True, timeout=10)
            if readiness.returncode == 0:
                break
            time.sleep(0.5)
        else:
            raise RuntimeError(f'Synthetic RabbitMQ did not become ready: {readiness.stderr[-1000:]}')
        assert f'rabbit@{hostname}' in ctl('eval', 'node().').stdout
        yield container_id, ctl
        ctl('stop')
        exit_code = subprocess.check_output(docker + ['wait', container_id], timeout=15)
        assert exit_code.strip() == b'0'
    finally:
        remove_container(container_id or name, owner, docker)


def inventory(data):
    files = {}
    for path in data.rglob('*'):
        assert not path.is_symlink()
        if path.is_file():
            with path.open('rb') as stream:
                files[path.relative_to(data).as_posix()] = hashlib.file_digest(stream, 'sha256').hexdigest()
    assert COOKIE in files and any(path.startswith('mnesia/') for path in files)
    return files


def observed(ctl, *arguments):
    return json.loads(ctl('--formatter=json', *arguments).stdout)


def expect_denied(ctl, user, password):
    result = ctl('authenticate_user', user, password, check=False)
    assert result.returncode != 0
    assert 'failed to authenticate' in (result.stdout + result.stderr).casefold()


def capture(root):
    data = root / 'rabbit-source'
    password = secrets.token_hex(32)
    with broker(root, data, 'source', OLD_USER, password) as (container_id, ctl):
        ctl('authenticate_user', OLD_USER, password)
        ctl('add_vhost', VHOST)
        definitions = {'queues': [{'name': QUEUE, 'vhost': VHOST, 'durable': True,
                                   'auto_delete': False, 'arguments': {'x-queue-type': 'classic'}}]}
        subprocess.run(['docker', 'exec', '-i', container_id, 'sh', '-c',
                        'umask 077; cat >/tmp/santa-fixture-definitions.json'],
                       input=json.dumps(definitions).encode(), check=True, timeout=10)
        ctl('import_definitions', '/tmp/santa-fixture-definitions.json')
        queues = observed(ctl, 'list_queues', '-p', VHOST, 'name', 'durable',
                          'messages_ready', 'messages_unacknowledged')
        assert queues == [{'name': QUEUE, 'durable': True, 'messages_ready': 0, 'messages_unacknowledged': 0}]
    return data, password, inventory(data)


def verify(root, quarantine, historical_password, expected_files):
    assert inventory(quarantine) == expected_files
    data = root / 'rabbit-fresh'
    password = secrets.token_hex(32)
    assert password != historical_password
    with broker(root, data, 'fresh', NEW_USER, password) as (_, ctl):
        ctl('authenticate_user', NEW_USER, password)
        assert {row['user'] for row in observed(ctl, 'list_users')} == {NEW_USER}
        assert {row['name'] for row in observed(ctl, 'list_vhosts', 'name')} == {'/'}
        assert observed(ctl, 'list_queues', '-p', '/', 'name') == []
        for user in (OLD_USER, NEW_USER):
            expect_denied(ctl, user, historical_password)
        ctl('authenticate_user', NEW_USER, password)
    assert inventory(data)[COOKIE] != expected_files[COOKIE]
    assert inventory(quarantine) == expected_files
    print('RabbitMQ history stayed quarantined while the fresh broker rejected historical credentials')
