"""Compare cold source bytes and exercise independently initialized targets."""
import json
from pathlib import Path
import re
import secrets

import rabbit_recovery_fixture as rabbit
import redis_recovery_fixture as redis


def inspect(docker, run, container):
    row, = json.loads(run(docker + ['inspect', container]))
    return row


def source_store(docker, run, container, reference, destination):
    row = inspect(docker, run, container)
    assert row['Id'] == container and row['Config']['Image'] == reference
    image = run(docker + ['image', 'inspect', '--format', '{{.Id}}', reference]).decode().strip()
    assert re.fullmatch(r'sha256:[a-f0-9]{64}', image) and row['Image'] == image
    mount, = [mount for mount in row['Mounts'] if mount['Destination'] == destination]
    assert mount['Type'] == 'volume'
    path = Path(mount['Source'])
    assert path.is_absolute() and path.resolve(strict=True) == path
    return {'reference': reference, 'id': image}, path


def verify_target(docker, run, container, image, data, destination):
    row = inspect(docker, run, container)
    assert row['Image'] == image
    assert row['HostConfig']['NetworkMode'] == 'none' and not row['HostConfig']['PortBindings']
    mount, = row['Mounts']
    assert (mount['Type'], mount['Source'], mount['Destination']) == ('bind', str(data), destination)


def exercise(docker, run, stage, scratch, images, old_identity, old_generation, old_user, old_password, uid):
    marker, guard = redis.policy_constants()
    redis_data = scratch / 'redis-fresh'
    with redis.redis(scratch, redis_data, 'native', image=images['redis']['id'], docker=docker) as client:
        verify_target(docker, run, client.name, images['redis']['id'], redis_data, '/data')
        assert client.command('DBSIZE') == 0
        redis.expect_denied(client, marker, guard, old_identity)
        identity, generation = secrets.token_hex(32), secrets.token_hex(16)
        assert identity != old_identity and generation != old_generation
        assert redis.admission.initialize_fresh(client, client, identity, 0, marker,
                                                require_empty_database=True, generation=generation) == 1
        assert client.command('DBSIZE') == 2
        assert client.command('HGET', client.make_key(redis.admission.STATE), 'generation') == generation
        assert client.eval(guard + 'return 1', 1, client.make_key(marker), identity) == 1
        redis.expect_denied(client, marker, guard, old_identity)
    stage('Fresh isolated Redis initialized a distinct generation and rejected the historical identity')

    rabbit_data = scratch / 'rabbit-fresh'
    fresh_password = secrets.token_hex(32)
    assert rabbit.NEW_USER != old_user and fresh_password != old_password
    with rabbit.broker(scratch, rabbit_data, 'native', rabbit.NEW_USER, fresh_password,
                       image=images['rabbitmq']['id'], docker=docker, hostname='rabbit-fresh',
                       uid=uid) as (container, ctl):
        verify_target(docker, run, container, images['rabbitmq']['id'], rabbit_data, '/var/lib/rabbitmq')
        stage('Fresh isolated RabbitMQ started on a distinct node with its own mount')
        assert {row['user'] for row in rabbit.observed(ctl, 'list_users')} == {rabbit.NEW_USER}
        assert {row['name'] for row in rabbit.observed(ctl, 'list_vhosts', 'name')} == {'/'}
        assert rabbit.observed(ctl, 'list_queues', '-p', '/', 'name') == []
        rabbit.expect_denied(ctl, old_user, old_password)
        rabbit.expect_denied(ctl, rabbit.NEW_USER, old_password)
        ctl('authenticate_user', rabbit.NEW_USER, fresh_password)
    stage('Fresh isolated RabbitMQ had no queues and rejected the historical credentials')
    return rabbit.inventory(rabbit_data)[rabbit.COOKIE]


# Executed in the original Django container. Output stays in the private driver.
REDIS_IDENTITY = """
import json
from azd_santa_admission import STATE
from azd_santa_operator import _expected_store_id, _security_client, STORE_GUARD, STORE_MARKER

cache, client = _security_client()
identity = _expected_store_id()
assert client.eval(STORE_GUARD + 'return 1', 1, cache.make_key(STORE_MARKER), identity) == 1
generation = client.hget(cache.make_key(STATE), 'generation').decode()
print(json.dumps([identity, generation]))
"""
