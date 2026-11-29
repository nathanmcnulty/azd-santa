"""Prepare only the reviewed Zentral pair using the normal core renderer."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tarfile

HERE = Path(__file__).resolve().parent
SERVER = HERE.parent / 'server'
LOCK = json.loads((HERE / 'pair.lock.json').read_text())
BASE, TARGET = LOCK['baseline'], LOCK['target']
REPINS = ('prepare_core_build.py', 'prepare_database_roles.py', 'prepare_zentral_eval.py',
          'prepare_worker_lifecycle.py', 'runtime_service.py', 'test_live_zentral.py')


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def unpack(archive, pin, destination):
    need(archive.stat().st_size <= 50 * 1024**2 and sha(archive) == pin['archiveSha256'],
         'Upstream archive failed immutable hash verification')
    name = 'zentral-' + pin['commit']
    with tarfile.open(archive, 'r:gz') as data:
        members = data.getmembers()
        need(len(members) <= 100000 and sum(i.size for i in members) <= 512 * 1024**2
             and all(Path(i.name).parts[0] == name for i in members), 'Archive layout outside reviewed bounds')
        data.extractall(destination, filter='data')
    source = destination / name
    source.chmod(0o755)
    for path in source.rglob('*'):
        if path.is_dir() and not path.is_symlink():
            path.chmod(0o755)
    return source


def file_hashes(root, pattern):
    return {path.relative_to(root).as_posix(): sha(path) for path in root.glob(pattern) if path.is_file()}


def verify_source_pair(original, target):
    before = file_hashes(original, '**/migrations/*.py')
    after = file_hashes(target, '**/migrations/*.py')
    need(all(after.get(path) == digest for path, digest in before.items()), 'Existing migration history changed')
    need({path: digest for path, digest in after.items() if path not in before} == LOCK['migrationSources'],
         'Forward migration sources differ from review')
    for pattern in ('zentral/contrib/santa/**/*', 'Dockerfile', 'LICENSE', 'requirements*.txt', 'package-lock.json'):
        need(file_hashes(original, pattern) == file_hashes(target, pattern), 'Reviewed upstream input drift: ' + pattern)


def target_tools(path):
    path.mkdir()
    for source in SERVER.glob('*.py'):
        raw = source.read_bytes()
        if source.name in REPINS:
            old = BASE['commit'].encode()
            need(raw.count(old) == 1, 'Cannot reproduce target tool from pinned input: ' + source.name)
            raw = raw.replace(old, TARGET['commit'].encode())
        if source.name == 'cold_backup.py':
            controller = (SERVER / 'runtime_service.py').read_bytes()
            original_sha = hashlib.sha256(controller).hexdigest().encode()
            target_sha = hashlib.sha256(controller.replace(BASE['commit'].encode(), TARGET['commit'].encode())).hexdigest().encode()
            need(raw.count(original_sha) == 1, 'Cold backup controller pin differs')
            raw = raw.replace(original_sha, target_sha)
        (path / source.name).write_bytes(raw)
    (path / 'zentral-source.lock.json').write_text(json.dumps({
        'repository': 'https://github.com/zentralopensource/zentral',
        'commit': TARGET['commit'],
        'archiveUrl': 'https://codeload.github.com/zentralopensource/zentral/tar.gz/' + TARGET['commit'],
        'archiveSha256': TARGET['archiveSha256'],
        'purpose': 'Private revision rehearsal against the reviewed Santa baseline'}, indent=2)+'\n')


def render(source, tools):
    output = source / 'Dockerfile.core'
    subprocess.run([sys.executable, str(tools / 'prepare_core_build.py'), '--source', str(source),
                    '--output', str(output)], check=True)
    text = output.read_text()
    for image, digest in LOCK['linuxAmd64BaseImages'].items():
        old = 'FROM ' + image + ' '
        need(text.count(old) == 1, 'Unexpected base-image input')
        text = text.replace(old, 'FROM '+image+'@'+digest+' ', 1)
    need('COPY ./ee ' not in text, 'Enterprise tree present in derived Dockerfile')
    output.write_text(text)
    return sha(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline-archive', required=True, type=Path)
    parser.add_argument('--target-archive', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(mode=0o700)
    original = unpack(args.baseline_archive, BASE, out)
    target = unpack(args.target_archive, TARGET, out)
    verify_source_pair(original, target)
    tools = out / 'target-server'
    target_tools(tools)
    hashes = {'baseline_dockerfile_sha256': render(original, SERVER), 'target_dockerfile_sha256': render(target, tools)}
    (out / 'preparation.json').write_text(json.dumps(hashes, sort_keys=True)+'\n')


if __name__ == '__main__':
    main()
