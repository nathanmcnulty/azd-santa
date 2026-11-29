"""Observe acknowledgment and redelivery of held Kombu deliveries on disposable RabbitMQ."""

import argparse
from contextlib import contextmanager
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time

QUEUE = 'santa-held-worker'
BODY = {'fixture': 'held'}
FAULT_ID = 'santa-held-worker-pre-ack-disconnect'
PROVENANCE = Path(__file__).with_name('rabbit_held_worker_provenance.json')


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8'))


def verify_provenance(selection, run, artifact, approved):
    repo_id = approved['repository_id']
    producer = {
        'id': approved['producer_run'],
        'head_sha': approved['producer_commit'],
        'path': approved['producer_workflow_path'],
        'workflow_id': approved['producer_workflow_id'],
        'event': 'workflow_dispatch',
        'status': 'completed',
        'conclusion': 'success',
    }
    if (any(run.get(key) != value for key, value in producer.items())
            or any((run.get(key) or {}).get('id') != repo_id
                   or (run.get(key) or {}).get('full_name') != approved['repository']
                   for key in ('repository', 'head_repository'))):
        raise ValueError('Producer run does not match the approved successful workflow')
    origin = artifact.get('workflow_run') or {}
    if (artifact.get('id') != selection or artifact.get('name') != approved['artifact_name']
            or artifact.get('digest') != approved['artifact_digest'] or artifact.get('expired') is not False
            or origin.get('id') != producer['id'] or origin.get('head_sha') != producer['head_sha']
            or origin.get('repository_id') != repo_id or origin.get('head_repository_id') != repo_id):
        raise ValueError('Artifact does not match the approved producer and digest')


def verify_kombu(evidence, approved):
    if evidence != approved['kombu']:
        raise ValueError('Worker did not use the approved Kombu version and mixin bytes')


def worker(role):
    import threading

    import kombu
    from kombu import mixins

    sys.path.insert(0, '/fixture')
    from worker_lifecycle import run_worker

    evidence = {
        'kombu_version': kombu.__version__,
        'kombu_mixins_sha256': hashlib.sha256(Path(mixins.__file__).read_bytes()).hexdigest(),
    }
    message_id = FAULT_ID if role == 'fault' else 'santa-held-worker-term'

    class Worker(mixins.ConsumerMixin):
        received = False

        def get_consumers(self, Consumer, channel):
            return [Consumer(queues=[queue], callbacks=[self.receive], accept=['json'],
                             prefetch_count=1)]

        def receive(self, body, message):
            if (self.received or body != BODY
                    or message.properties.get('message_id') != message_id):
                raise ValueError('Unexpected synthetic delivery')
            self.received = True
            deadline = time.monotonic() + 20
            while not self.should_stop:
                if time.monotonic() >= deadline:
                    raise TimeoutError('Held callback exceeded its deadline')
                time.sleep(0.05)
            if role == 'fault':
                raise RuntimeError('Fault worker received TERM instead of being killed')
            message.ack()

    queue = kombu.Queue(QUEUE)
    with kombu.Connection(hostname='127.0.0.1', userid='santa-held-worker',
                          password=os.environ.pop('SANTA_FIXTURE_PASSWORD'),
                          connect_timeout=3) as connection:
        if role == 'receiver':
            with connection.channel() as channel:
                received = receive_returned(queue(channel))
            print(json.dumps({**evidence, 'delivery': received}), flush=True)
            return
        if role == 'fault':
            print(json.dumps(evidence), flush=True)
        with connection.channel() as channel:
            kombu.Producer(channel).publish(BODY, routing_key=QUEUE, message_id=message_id,
                                             serializer='json', declare=[queue], retry=False)
        consumer = Worker()
        consumer.connection = connection
        proof = threading.Event()
        run_worker(consumer, threading.Event(), proof)
        if not (consumer.received and proof.is_set()):
            raise RuntimeError('Held worker exited without clean callback proof')
    print(json.dumps(evidence), flush=True)


def receive_returned(queue):
    message = queue.get(no_ack=False, accept=['json'])
    if message is None:
        raise RuntimeError('Replacement receiver found no delivery')
    delivery = {
        'message_id': message.properties.get('message_id'),
        'redelivered': message.delivery_info.get('redelivered'),
    }
    if (message.payload != BODY or delivery['message_id'] != FAULT_ID
            or delivery['redelivered'] is not True):
        raise RuntimeError('Replacement receiver did not get the expected redelivery')
    message.ack()
    if queue.get(no_ack=False, accept=['json']) is not None:
        raise RuntimeError('Replacement receiver found an extra delivery')
    return delivery


def docker(*arguments, timeout=15, env=None):
    return subprocess.run(['docker', *arguments], timeout=timeout, env=env, check=True,
                          text=True, capture_output=True).stdout.strip()


def observe(approved, root):
    from rabbit_recovery_fixture import IMAGE, OWNER_LABEL, SERVER, broker, observed, owned_container_id, remove_container

    image = approved['image_id']

    identity = docker('image', 'inspect', '--format', '{{.Id}} {{.Os}}/{{.Architecture}}', image)
    if identity != f'{image} linux/amd64':
        raise ValueError('Selected worker image ID or platform differs')

    password = secrets.token_hex(32)
    with broker(root, root / 'held', 'held', QUEUE, password) as (broker_id, ctl):
        env = {**os.environ, 'SANTA_FIXTURE_PASSWORD': password}
        helper = SERVER / 'worker_lifecycle.py'
        fixture = Path(__file__).resolve()

        def queues():
            return observed(partial(ctl, timeout=5), 'list_queues', '-p', '/', 'name',
                            'messages_ready', 'messages_unacknowledged')

        @contextmanager
        def run(role):
            container = f'ci{root.name}-rabbit-held-{role}'
            owner = secrets.token_hex(16)
            worker_id = None
            # The unique name also lets cleanup cover an interrupted create.
            try:
                docker('run', '--detach', '--pull=never', '--name', container,
                       '--label', f'{OWNER_LABEL}={owner}',
                       '--network', f'container:{broker_id}', '--read-only', '--user', '65534:65534',
                       '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
                       '--memory', '256m', '--cpus', '1', '--pids-limit', '32',
                       '--mount', f'type=bind,source={helper},target=/fixture/worker_lifecycle.py,readonly',
                       '--mount', f'type=bind,source={fixture},target=/fixture/probe.py,readonly',
                       '--env', 'SANTA_FIXTURE_PASSWORD', '--entrypoint', 'python',
                       image, '-I', '-B', '/fixture/probe.py', '--worker', role, env=env)
                worker_id = owned_container_id(container, owner)
                if worker_id is None:
                    raise RuntimeError(f'{role} container disappeared before queue inspection')
                yield worker_id
            finally:
                remove_container(worker_id or container, owner)

        def wait_for_counts(ready, unacknowledged):
            expected = {'name': QUEUE, 'messages_ready': ready, 'messages_unacknowledged': unacknowledged}
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                if queues() == [expected]:
                    return expected
                time.sleep(0.2)
            raise RuntimeError(f'RabbitMQ never reported the expected queue state {expected}')

        with run('term') as worker_id:
            before = wait_for_counts(0, 1)
            docker('kill', '--signal=TERM', worker_id)
            if docker('wait', worker_id) != '0':
                raise RuntimeError('Held worker did not exit cleanly')
            evidence = json.loads(docker('logs', worker_id))
            verify_kombu(evidence, approved)
            after = wait_for_counts(0, 0)

        with run('fault') as worker_id:
            before_kill = wait_for_counts(0, 1)
            docker('kill', '--signal=KILL', worker_id)
            if docker('wait', worker_id) != '137':
                raise RuntimeError('Fault worker did not exit with the expected SIGKILL status')
            verify_kombu(json.loads(docker('logs', worker_id)), approved)
            returned = wait_for_counts(1, 0)

        with run('receiver') as worker_id:
            if docker('wait', worker_id) != '0':
                raise RuntimeError('Replacement receiver did not validate and drain the redelivery')
            receiver = json.loads(docker('logs', worker_id))
            delivery = receiver.pop('delivery')
            verify_kombu(receiver, approved)
            drained = wait_for_counts(0, 0)

        return {**evidence, 'worker_image': image, 'rabbitmq_image': IMAGE,
                'worker_helper_sha256': hashlib.sha256(helper.read_bytes()).hexdigest(),
                'before_term': before, 'after_worker_exit': after,
                'redelivery': {'before_kill': before_kill, 'after_kill': returned,
                               'delivery': delivery, 'after_receiver_exit': drained}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--worker', choices=('term', 'fault', 'receiver'), help=argparse.SUPPRESS)
    parser.add_argument('--verify-provenance', nargs=3, metavar=('ARTIFACT_ID', 'RUN_JSON', 'ARTIFACT_JSON'))
    args = parser.parse_args()
    if args.worker:
        worker(args.worker)
        return
    approved = read_json(PROVENANCE)
    if args.verify_provenance:
        selection, run, artifact = args.verify_provenance
        if not re.fullmatch(r'[0-9]{1,18}', selection):
            parser.error('An exact artifact ID is required')
        verify_provenance(int(selection), read_json(Path(run)), read_json(Path(artifact)), approved)
        return
    with tempfile.TemporaryDirectory(prefix='santa-held-') as directory:
        print(json.dumps(observe(approved, Path(directory)), sort_keys=True))


if __name__ == '__main__':
    main()
