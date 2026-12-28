"""Admit the optional Entra credential before starting the bound runtime."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import types
import uuid

GROUP = 1999
CONTROLLER_SHA256 = 'f0a8961f64e48471eed71757805ae4e29ee080aef30c6ab9ec040eafaf443099'
DIGEST_KEY = 'AZD_SANTA_ENTRA_CLIENT_SECRET_SHA256'
WEB_ENV = {'AZD_SANTA_ENTRA_TENANT_ID', 'AZD_SANTA_ENTRA_CLIENT_ID',
           'AZD_SANTA_ENTRA_OPERATOR_OBJECT_ID', DIGEST_KEY}
READBACK = (
    '{"id":{{json .Id}},"image":{{json .Image}},'
    '"project":{{json (index .Config.Labels "com.docker.compose.project")}},'
    '"service":{{json (index .Config.Labels "com.docker.compose.service")}},'
    '"oneoff":{{json (index .Config.Labels "com.docker.compose.oneoff")}},'
    '"groups":{{json .HostConfig.GroupAdd}}}'
)


def groups_for(name):
    return [str(GROUP)] if name == 'web' else []


def verify_credential(compose, services, checked_path):
    for name, declaration in services.items():
        env_files = declaration.get('env_file', [])
        if (declaration.get('group_add', []) != groups_for(name)
                or (name == 'web' and env_files != ['./runtime.env', './entra.env'])
                or (name != 'web' and './entra.env' in env_files)
                or any(key.startswith('AZD_SANTA_ENTRA_') for key in declaration.get('environment', {}))):
            raise ValueError('Entra requires the exact web-only credential declaration')

    env = checked_path(compose.parent / 'entra.env', private=True)
    with env.open('rb') as stream:
        raw = stream.read(4097)
    if len(raw) > 4096:
        raise ValueError('Entra credential binding is invalid')
    pairs = [line.split('=', 1) for line in raw.decode('ascii').splitlines()]
    values = dict(pairs)
    if (len(pairs) != len(values) or set(values) - {'AZD_SANTA_ENTRA_ADMIN_GROUP_ID'} != WEB_ENV
            or not re.fullmatch(r'[a-f0-9]{64}', values[DIGEST_KEY])):
        raise ValueError('Entra credential binding is invalid')

    credential = checked_path(compose.parent / 'conf/entra-secret', private=False)
    descriptor = os.open(credential, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != GROUP
                or stat.S_IMODE(info.st_mode) != 0o440):
            raise ValueError('Entra credential metadata differs')
        secret = stream.read(513)
    if (not re.fullmatch(rb'(?:[A-Za-z0-9_.~-]{1,512}|/subscriptions/[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}/resourceGroups/rg-azd-santa-vm-[a-z0-9][a-z0-9-]{1,31}/providers/Microsoft\.ManagedIdentity/userAssignedIdentities/id-santa-operator)', secret)
            or hashlib.sha256(secret).hexdigest() != values[DIGEST_KEY]):
        raise ValueError('Entra credential checksum differs')


def helper_compose(data):
    # One-off management commands need base.json, never the credential mount.
    web = {**data['services']['web']}
    web.pop('group_add')
    web['env_file'] = ['./runtime.env']
    web['volumes'] = ['./conf/base.json:/zentral-eval-conf/base.json:ro', 'media_data:/var/zentral']
    return {**data, 'services': {**data['services'], 'web': web}}


def helper_command(docker, compose, config, project):
    return docker + ['compose', '--project-name', project, '--project-directory',
                     str(compose.parent), '-f', str(config)]


def admit(runtime, pinned, selected):
    pinned.load_manifest(runtime.manifest_path, runtime.digest)
    verify_credential(Path(runtime.binding['compose']), runtime.data['services'], pinned.checked_path)
    runtime.container_generation(selected)
    result = runtime.call('entra-container-groups', pinned.DOCKER + [
        'inspect', '--format', READBACK, *selected.values()], record=False)
    rows = [json.loads(line) for line in result.stdout.splitlines()]
    by_id = {row['id']: row for row in rows}
    if len(rows) != len(selected) or set(by_id) != set(selected.values()):
        raise ValueError('Entra container identities differ')
    for name, cid in selected.items():
        row = by_id[cid]
        image = runtime.images[runtime.data['services'][name]['image']]['Id']
        groups = row['groups'] if row['groups'] is not None else []
        if (row['image'] != image or row['project'] != runtime.project
                or row['service'] != name or row['oneoff'] != 'False' or groups != groups_for(name)):
            raise ValueError('Entra container group or identity differs')


def runtime_type(pinned):
    class EntraRuntime(pinned.Runtime):
        def check_entra(self):
            admit(self, pinned, self.inspect(running=False, record=False))

        def backing_data(self):
            # The supervisor has closed application admission before this hook.
            self.check_entra()
            return super().backing_data()

        def oneoff(self, label, args, timeout=60):
            self.check_entra()
            compose = Path(self.binding['compose'])
            config = self.evidence / 'entra-management-compose.json'
            if not config.exists():
                pinned.private_write(config, helper_compose(self.data))
            command = helper_command(pinned.DOCKER, compose, config, self.project)
            name = 'santa-runtime-check-' + uuid.uuid4().hex
            self.helpers.add(name)
            try:
                return self.call(label, command + ['run', '--rm', '--no-deps', '--pull', 'never',
                                 '--name', name, '--entrypoint', 'python', 'web', *args], timeout=timeout)
            finally:
                self.stop_helpers()

        def start_ids(self, label, names):
            self.check_entra()
            return super().start_ids(label, names)

    return EntraRuntime


def install(pinned, script, manifest, digest):
    binding, data = pinned.load_manifest(manifest, digest)
    verify_credential(Path(binding['compose']), data['services'], pinned.checked_path)
    raw = pinned.unit_text(script, manifest, digest).encode()
    unit = pinned.UNIT
    try:
        descriptor = os.open(unit, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    except FileExistsError:
        info = unit.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
                or unit.read_bytes() != raw):
            raise ValueError('Existing service differs; deliberate upgrade required') from None
    else:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        pinned.sync_directory(unit.parent)
    subprocess.run(['systemctl', 'daemon-reload'], check=True, capture_output=True, timeout=30)
    subprocess.run(['systemctl', 'enable', '--now', unit.name], check=True, capture_output=True, timeout=450)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('install', 'run'))
    parser.add_argument('--manifest', type=Path, required=True)
    parser.add_argument('--sha256', required=True)
    args = parser.parse_args()
    if sys.platform != 'linux' or not sys.flags.isolated or os.geteuid() != 0:
        raise ValueError('Isolated privileged Linux runtime required')
    script = Path(__file__).absolute()
    controller = script.with_name('runtime_service.py')
    source = controller.read_bytes()
    if hashlib.sha256(source).hexdigest() != CONTROLLER_SHA256:
        raise ValueError('Pinned recovery controller differs')
    pinned = types.ModuleType('runtime_service')
    pinned.__file__ = str(controller)
    exec(compile(source, str(controller), 'exec'), pinned.__dict__)
    pinned.checked_path(script)
    pinned.trusted_sources()
    if args.operation == 'install':
        install(pinned, script, args.manifest, args.sha256)
    else:
        runtime_type(pinned)(args.manifest, args.sha256).supervise()


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print('Private Entra runtime admission failed; inspect retained private evidence.', file=sys.stderr)
        raise SystemExit(1)
