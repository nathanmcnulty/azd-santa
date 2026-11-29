"""Run the normal private staging, revision migration and Santa fixture on disposable Docker."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from types import SimpleNamespace
import urllib.request

from prepare import BASE, HERE, SERVER, TARGET, need, sha

sys.path.insert(0, str(SERVER))
import stage_runtime
import test_live_zentral as santa
from upgrade_core_runtime import transition
import vm_candidate_runtime as guest

DOCKER = stage_runtime.DOCKER
APPS = ('web', 'workers', 'celery')
DEP = ('db', 'redis', 'rabbitmq', 'elastic')
SEED = """
from realms.models import Realm, RealmUser
r=Realm.objects.create(name='Offline migration fixture', backend='ldap')
RealmUser.objects.create(realm=r, username='fixture-scim', scim_external_id='fixture-external')
RealmUser.objects.create(realm=r, username='fixture-local')
"""
VERIFY = """
from realms.models import RealmUser
scim=RealmUser.objects.get(username='fixture-scim')
local=RealmUser.objects.get(username='fixture-local')
assert scim.scim_updated_at==scim.updated_at and local.scim_updated_at is None
"""


def command(argv, *, seconds=180, capture=False):
    result = subprocess.run(argv, check=True, text=True, timeout=seconds,
        env={k:v for k,v in os.environ.items() if not k.startswith(('DOCKER_', 'COMPOSE_'))},
        capture_output=capture)
    return result.stdout


def build(prepared, pin):
    root = prepared / ('zentral-' + pin['commit'])
    iid = prepared / (pin['commit'] + '.iid')
    command(DOCKER + ['build', '--platform', 'linux/amd64', '--iidfile', str(iid),
        '--build-arg', 'APP_ENV=core', '--build-arg', 'APP_VERSION='+pin['commit'],
        '--label', 'org.opencontainers.image.revision='+pin['commit'],
        '--label', 'io.azd-santa.variant=core-experiment', '-f', str(root/'Dockerfile.core'), str(root)], seconds=1440)
    image = iid.read_text().strip()
    row, = json.loads(command(DOCKER + ['image', 'inspect', image], capture=True))
    need(row['Id'] == image and row['Architecture'] == 'amd64'
         and row['Config']['Labels']['org.opencontainers.image.revision'] == pin['commit'],
         'Image identity differs from build output')
    command(DOCKER + ['run', '--rm', '--network', 'none', '--pull', 'never',
        '--entrypoint', 'python', image, '-I', '-c',
        "from pathlib import Path; assert not Path('/zentral/ee').exists(); "
        "assert Path('/usr/share/doc/zentral/LICENSE').is_file()"])
    return image


def compose(path):
    return DOCKER + ['compose', '-f', str(path)]


def manage(path, *arguments):
    return compose(path) + ['run', '--rm', '--no-deps', '--pull', 'never', '-T',
        '--entrypoint', 'python', 'web', 'server/manage.py', *arguments]


def readiness():
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    until = time.monotonic()+100
    while time.monotonic() < until:
        try:
            with opener.open('http://127.0.0.1:8000/accounts/login/', timeout=3) as response:
                if response.status == 200:
                    return
        except OSError:
            pass
        time.sleep(2)
    raise TimeoutError('Loopback login readiness failed')


def ids(path, names):
    return {name: command(compose(path) + ['ps', '--all', '--quiet', name], capture=True).strip()
            for name in names}


def rehearse(prepared, runtime, source, target):
    original = runtime / 'compose.json'
    fixture = runtime / 'fixture.json'
    old_root = prepared / ('zentral-' + BASE['commit'])
    selected = original
    try:
        stage_runtime.stage(old_root, SERVER/'dependency-images.lock.json', runtime, source)
        command(manage(original, 'operator_security_store', 'fresh'))
        command(manage(original, 'shell', '--no-imports', '-c', SEED))
        command(compose(original) + ['up', '-d', '--no-deps', '--pull', 'never', *APPS])
        readiness()
        santa.run(original, fixture, True)
        upgraded, carried = transition(original, fixture, target, 'ci-disposable', 'forward-pair')
        old_deps = ids(original, DEP)
        need(all(old_deps.values()), 'Expected four running backing containers')
        command(compose(original) + ['stop', '--timeout', '60', *APPS])
        command(compose(original) + ['rm', '-f', *APPS])
        selected = upgraded
        command(compose(upgraded) + ['up', '--no-start', '--no-deps', '--no-build', '--no-recreate',
                                   '--pull', 'never', *APPS])
        need(ids(upgraded, DEP) == old_deps, 'Migration changed backing-service containers')
        migrations = json.loads((HERE/'migrations.json').read_text())
        digest = hashlib.sha256(json.dumps(migrations, separators=(',', ':')).encode()).hexdigest()
        for apply in (False, True):
            argv = guest.migration_command(SimpleNamespace(command=compose(upgraded)),
                    'santa-forward-migration', runtime/'migration.env', digest, apply=apply)
            output = command(argv, seconds=650 if apply else 130, capture=True)
            actual = [line for line in output.splitlines() if line.startswith('SANTA_MIGRATION_PLAN:')]
            need(actual == ['SANTA_MIGRATION_PLAN:'+digest], 'Actual Django plan differs from reviewed migration list')
        command(manage(upgraded, 'operator_database', 'check'))
        command(manage(upgraded, 'shell', '--no-imports', '-c', VERIFY))
        command(compose(upgraded) + ['up', '-d', '--no-deps', '--no-recreate', '--pull', 'never', *APPS])
        readiness()
        # The target harness checks its source commit as well as the Compose digest.
        # The source transition already checked the preserved identities and binding.
        prepared_fixture = json.loads(carried.read_text())
        need(prepared_fixture['commit'] == BASE['commit'], 'Source fixture pin changed')
        prepared_fixture['commit'] = TARGET['commit']
        target_fixture = runtime/'fixture-target.json'
        stage_runtime.write_private(target_fixture, prepared_fixture)
        command([sys.executable, str(prepared/'target-server/test_live_zentral.py'),
            '--compose', str(upgraded), '--fixture', str(target_fixture)], seconds=180)
        return {'migration_plan_sha256': digest, 'ordered_migrations': migrations,
                'scim_backfill_verified': True, 'runtime_role_verified': True, 'synthetic_santa_verified': True,
                'backing_container_ids_retained': True}
    finally:
        if selected.exists():
            command(compose(selected) + ['down', '--volumes', '--timeout', '45'], seconds=150)


def artifacts(prepared, output, source, target, checks):
    output.mkdir(mode=0o700)
    tools = output/'target-server'
    tools.mkdir()
    for name in (*guest.SOURCE_FILES, 'zentral-source.lock.json'):
        (tools/name).write_bytes((prepared/'target-server'/name).read_bytes())
    target_root = prepared/('zentral-'+TARGET['commit'])
    for original, name in ((target_root/'LICENSE', 'LICENSE.upstream'),
                           (target_root/'Dockerfile.core', 'Dockerfile.core'),
                           (HERE/'migrations.json', 'migrations.json'), (HERE/'pair.lock.json', 'pair.lock.json')):
        (output/name).write_bytes(original.read_bytes())
    archive = output/'target-image.tar.gz'
    # Save by ID, with no tag or registry publication.
    intermediate = prepared/'target-image.tar'
    command(DOCKER + ['save', '--output', str(intermediate), target], seconds=320)
    with archive.open('xb') as stream:
        subprocess.run(['gzip', '-n', '-c', str(intermediate)], stdout=stream, check=True, timeout=320)
    intermediate.unlink()
    command(DOCKER + ['image', 'rm', target])
    command(DOCKER + ['load', '--input', str(archive)], seconds=320)
    need(command(DOCKER + ['image', 'inspect', '--format', '{{.Id}}', target], capture=True).strip() == target,
         'Image tar readback differed')
    record = {**checks, **json.loads((prepared/'preparation.json').read_text()),
              'baseline_image_id': source, 'target_image_id': target, 'image_archive_sha256': sha(archive),
              'scope': 'disposable-linux-docker-fixture'}
    (output/'qualification.json').write_text(json.dumps(record, indent=2, sort_keys=True)+'\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepared', required=True, type=Path)
    parser.add_argument('--runtime', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    need(os.geteuid() == 0, 'Use a disposable root-controlled Linux Docker runner')
    os.umask(0o077)
    source, target = (build(args.prepared, pin) for pin in (BASE, TARGET))
    checks = rehearse(args.prepared, args.runtime, source, target)
    artifacts(args.prepared, args.output, source, target, checks)


if __name__ == '__main__':
    main()
