"""Observe a held Kombu delivery across TERM on disposable RabbitMQ."""

import argparse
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


def worker():
    import threading

    import kombu
    from kombu import mixins

    sys.path.insert(0, '/fixture')
    from worker_lifecycle import run_worker

    class Worker(mixins.ConsumerMixin):
        received = False

        def get_consumers(self, Consumer, channel):
            return [Consumer(queues=[queue], callbacks=[self.receive], accept=['json'],
                             prefetch_count=1)]

        def receive(self, body, message):
            if self.received or body != {'fixture': 'held'}:
                raise ValueError('Unexpected synthetic delivery')
            self.received = True
            deadline = time.monotonic() + 20
            while not self.should_stop:
                if time.monotonic() >= deadline:
                    raise TimeoutError('TERM did not reach the held callback')
                time.sleep(0.05)
            message.ack()

    queue = kombu.Queue(QUEUE)
    with kombu.Connection(hostname='127.0.0.1', userid='santa-held-worker',
                          password=os.environ.pop('SANTA_FIXTURE_PASSWORD'),
                          connect_timeout=3) as connection:
        with connection.channel() as channel:
            kombu.Producer(channel).publish({'fixture': 'held'}, routing_key=QUEUE,
                                             serializer='json', declare=[queue], retry=False)
        consumer = Worker()
        consumer.connection = connection
        proof = threading.Event()
        run_worker(consumer, threading.Event(), proof)
        if not (consumer.received and proof.is_set()):
            raise RuntimeError('Held worker exited without clean callback proof')
    print(json.dumps({
        'kombu_version': kombu.__version__,
        'kombu_mixins_sha256': hashlib.sha256(Path(mixins.__file__).read_bytes()).hexdigest(),
    }), flush=True)


def docker(*arguments, timeout=15, env=None, check=True):
    return subprocess.run(['docker', *arguments], timeout=timeout, env=env, check=check,
                          text=True, stdout=subprocess.PIPE).stdout.strip()


def observe(image, root):
    from rabbit_recovery_fixture import IMAGE, SERVER, broker, observed

    identity = docker('image', 'inspect', '--format', '{{.Id}} {{.Os}}/{{.Architecture}}', image)
    if identity != f'{image} linux/amd64':
        raise ValueError('Selected worker image ID or platform differs')

    password = secrets.token_hex(32)
    with broker(root, root / 'held', 'held', QUEUE, password) as (name, ctl):
        container = name + '-worker'
        env = {**os.environ, 'SANTA_FIXTURE_PASSWORD': password}
        helper = SERVER / 'worker_lifecycle.py'
        fixture = Path(__file__).resolve()

        def queues():
            return observed(partial(ctl, timeout=5), 'list_queues', '-p', '/', 'name',
                            'messages_ready', 'messages_unacknowledged')

        # A unique name lets cleanup also cover a failed or interrupted create.
        try:
            docker('run', '--detach', '--pull=never', '--name', container,
                   '--network', f'container:{name}', '--read-only', '--user', '65534:65534',
                   '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
                   '--memory', '256m', '--cpus', '1', '--pids-limit', '32',
                   '--mount', f'type=bind,source={helper},target=/fixture/worker_lifecycle.py,readonly',
                   '--mount', f'type=bind,source={fixture},target=/fixture/probe.py,readonly',
                   '--env', 'SANTA_FIXTURE_PASSWORD', '--entrypoint', 'python',
                   image, '-I', '-B', '/fixture/probe.py', '--worker', env=env)
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                before = queues()
                if before == [{'name': QUEUE, 'messages_ready': 0, 'messages_unacknowledged': 1}]:
                    break
                time.sleep(0.2)
            else:
                raise RuntimeError('RabbitMQ never observed one held delivery')
            docker('kill', '--signal=TERM', container)
            if docker('wait', container) != '0':
                raise RuntimeError('Held worker did not exit cleanly')
            evidence = json.loads(docker('logs', container))
            after = queues()
            if after != [{'name': QUEUE, 'messages_ready': 0, 'messages_unacknowledged': 0}]:
                raise RuntimeError('RabbitMQ retained the delivery after worker disconnect')
            return {**evidence, 'worker_image': image, 'rabbitmq_image': IMAGE,
                    'worker_helper_sha256': hashlib.sha256(helper.read_bytes()).hexdigest(),
                    'before_term': before[0], 'after_worker_exit': after[0]}
        finally:
            docker('rm', '-f', '-v', container, check=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--worker', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--image')
    args = parser.parse_args()
    if args.worker:
        worker()
        return
    if not re.fullmatch(r'sha256:[a-f0-9]{64}', args.image or ''):
        parser.error('An exact local worker image ID is required')
    with tempfile.TemporaryDirectory(prefix='santa-held-') as directory:
        print(json.dumps(observe(args.image, Path(directory)), sort_keys=True))


if __name__ == '__main__':
    main()
