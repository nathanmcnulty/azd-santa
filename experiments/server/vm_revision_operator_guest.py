"""Run Command worker for one selected revision operation."""
import base64
import io
import json
import os
from pathlib import Path
import re
import subprocess
import zipfile

from vm_candidate_runtime import (ROOT, SOURCE_FILES, UNIT, attest_target, document, metadata,
                                  need, pinned, secure_file, sha, write_bytes)


def directory(path):
    path.mkdir(mode=0o700, exist_ok=True)
    need(path == path.resolve(strict=True) and path.stat().st_uid == 0
         and path.stat().st_mode & 0o077 == 0, 'Private operation directory required')


def exclusive_or_match(path, body):
    try:
        write_bytes(path, body)
    except FileExistsError:
        need(secure_file(path, private=True) == body, 'Existing operation bytes differ')


def selection(root, output, binding, expected, target, original):
    unit = secure_file(UNIT, root=UNIT.parent).decode()
    matches = re.findall(r'(?m)^ExecStart=/usr/bin/python3 -I (/[A-Za-z0-9/_.-]+/runtime_service.py) '
                         r'run --manifest (/[A-Za-z0-9/_.-]+/manifest.json) --sha256 ([a-f0-9]{64})$', unit)
    need(len(matches) == 1, 'Expected one exact installed runtime unit')
    controller, manifest, digest = matches[0]
    source = secure_file(controller)
    old = document(pinned(manifest, digest, private=True))
    compose = Path(binding['ComposePath'])
    need(digest == expected['original_manifest_sha256'] and old['compose'] == str(compose)
         and old['files'][str(compose)] == binding['ComposeSha256'] and old['source_commit'] == expected['old_commit']
         and old['source_commit'] != expected['target_commit']
         and sha(source) == old['controller_sha256'], 'Installed runtime is outside the approved revision pair')
    raw = document(pinned(compose, binding['ComposeSha256'], private=True))
    need(raw['services']['web']['image'] == binding['ImageId'] != expected['image_id'],
         'Original and target immutable images must differ')
    generation = Path(manifest).parent / 'container-generation.json'
    pinned(generation, expected['original_generation_sha256'], private=True)
    pinned(Path(manifest).parent / 'backup-request.json', expected['backup_request_sha256'], private=True)
    target |= {key: value for key, value in expected.items() if key not in ('old_commit', 'target_commit')}
    target.update(scope='azd-santa-vm-candidate-selection-v1', operation_id=root.name, original_manifest=manifest,
                  original_controller=controller, original_controller_sha256=sha(source),
                  migration_env_sha256=sha(secure_file(compose.with_name('migration.env'), private=True)),
                  candidate_bundle=str(root / 'bundle'))
    body = json.dumps(target, sort_keys=True, separators=(',', ':')).encode()
    exclusive_or_match(output, body)
    return {'selection_sha256': sha(body), 'original': original}


def dispatch(request):
    need(os.geteuid() == 0, 'Privileged guest staging required')
    operation = request['operation']
    need(re.fullmatch('[a-f0-9]{64}', operation), 'Operation digest required')
    target = request['target']
    action = request['action']
    original = action.startswith('original-')
    attest_target(target, metadata(), original=original)
    base = ROOT / 'operator-revisions'
    folder = base / operation
    if action in ('chunk', 'original-chunk', 'prepare', 'original-prepare'):
        directory(base)
        directory(folder)
    adapter = folder / 'vm_candidate_runtime.py'
    selection_path = folder / 'selection.json'
    if action in ('chunk', 'original-chunk'):
        index = request['index']
        need(type(index) is int and 0 <= index < 24, 'Invalid chunk index')
        data = base64.b64decode(request['data'], validate=True)
        need(0 < len(data) <= 9600, 'Invalid chunk length')
        exclusive_or_match(folder / ('chunk-' + str(index)), data)
        return {'chunk': index, 'sha256': sha(data)}
    if action in ('prepare', 'original-prepare'):
        count = request['count']
        need(type(count) is int and 1 <= count <= 24, 'Invalid chunk count')
        archive = b''.join(secure_file(folder / ('chunk-' + str(index)), private=True) for index in range(count))
        need(sha(archive) == request['archive_sha256'], 'Guest bundle digest differs')
        bundle = folder / 'bundle'
        directory(bundle)
        with zipfile.ZipFile(io.BytesIO(archive)) as source:
            names = {*SOURCE_FILES, 'bundle.json', adapter.name}
            need(len(source.infolist()) == len(names) and set(source.namelist()) == names
                 and all(0 < info.file_size <= 262144 for info in source.infolist()), 'Unexpected guest bundle members')
            manifest = document(source.read('bundle.json'))
            need(sha(source.read('bundle.json')) == request['expected']['candidate_revision'],
                 'Target bundle manifest digest differs')
            for name in names:
                raw = source.read(name)
                if name in SOURCE_FILES:
                    need(sha(raw) == manifest['files'][name]['sha256'], 'Candidate source changed')
                if name == adapter.name:
                    need(sha(raw) == request['adapter_sha256'], 'Guest adapter changed')
                exclusive_or_match(adapter if name == adapter.name else bundle / name, raw)
        result = selection(folder, selection_path, request['binding'], request['expected'], target, original)
        for index in range(count):
            (folder / ('chunk-' + str(index))).unlink()
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
        return result
    need(action in ('plan', 'apply', 'observe', 'original-resume', 'original-observe'), 'Unknown guest action')
    body = pinned(selection_path, request['selection_sha256'], private=True)
    pinned(adapter, request['adapter_sha256'], private=True)
    mapped = {'original-resume': 'resume-original', 'original-observe': 'observe-original'}
    command = ['/usr/bin/python3', '-I', str(adapter), mapped.get(action, action), '--selection', str(selection_path)]
    if action != 'plan':
        command += ['--plan-sha256', sha(body)]
    if action in ('apply', 'original-resume'):
        unit = 'azd-santa-revision-' + operation[:24] + ('-resume' if original else '')
        marker = folder / ('resume-launched' if original else 'candidate-launched')
        write_bytes(marker, json.dumps({'unit': unit}).encode())
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
        subprocess.run(['systemd-run', '--no-block', '--unit=' + unit, '--property=Type=oneshot',
                        '--property=RuntimeMaxSec=1600', '--property=TimeoutStartSec=1600',
                        '--property=Restart=no', '--property=UMask=0077', *command],
                       check=True, capture_output=True, timeout=25)
        return {'state': 'submitted', 'guest_verified': False, 'unit': unit}
    result = subprocess.run(command, check=True, capture_output=True, timeout=75)
    return document(result.stdout)


def main():
    request = document(base64.b64decode(os.environ['SANTA_REVISION_REQUEST'], validate=True))
    result = dispatch(request)
    print('SANTA_REVISION_JSON:' + json.dumps({'nonce': request['nonce'], 'result': result}, separators=(',', ':')))


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print('Selected revision guest operation rejected or unknown; inspect the private attempt.', file=sys.stderr)
        raise SystemExit(1)
