"""Original Unlicense bounded source relay and same-job observation only."""
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

ROOT = Path('/var/lib/azd-santa-qualification')
ACTIVE = ROOT / 'private-azd-install.json'
FILES = {'private_install.py', 'private_install_transport.py', 'bootstrap-host.sh', 'prepare_source.py',
    'prepare_core_build.py', 'prepare_operator_mfa.py', 'operator_mfa.py', 'prepare_operator_recovery.py',
    'operator_recovery.py', 'sealed_setup.py', 'prepare_request_limits.py', 'santa_request_limits.py',
    'prepare_database_roles.py', 'database_roles.py', 'prepare_zentral_eval.py', 'stage_runtime.py',
    'runtime_service.py', 'entra_runtime.py', 'santa_admission.py', 'cold_backup.py', 'native_snapshot.py',
    'worker_lifecycle.py', 'prepare_worker_lifecycle.py', 'test_live_zentral.py',
    'zentral-source.lock.json', 'dependency-images.lock.json', 'prepare_held_https.py',
    'https_edge.py', 'prepare_https_proxy.py', 'caddy.lock.json'}
FAILURE_CODES = {
    '40': 'source-verification', '41': 'vm-identity', '42': 'fresh-state',
    '43': 'docker-prerequisites', '44': 'source-build', '45': 'runtime-initialization',
    '46': 'held-https-staging',
}


def need(value):
    if not value: raise ValueError('Private installer transport boundary failed')


def exclusive(path, raw, mode=0o600):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(descriptor, 'wb') as output:
        output.write(raw); output.flush(); os.fsync(output.fileno())
    sync_directory(path.parent)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)


def secure(path):
    need(path == path.resolve(strict=True))
    for item in (path, *path.parents):
        info = item.stat(); need(info.st_uid == 0 and not info.st_mode & 0o022)


def command(args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=30)
    need(result.returncode == 0)
    return result.stdout


def completion(directory, active):
    path = directory / 'complete.json'; secure(path)
    raw = path.read_bytes(); value = json.loads(raw)
    need(set(value) == {'scope', 'bundle_sha256', 'outputs', 'limitation'} and
         value['scope'] == 'private-azd-install-complete' and value['bundle_sha256'] == active['bundle_sha256'])
    need(all(value['outputs'][key] == item for key, item in active['target'].items()))
    if 'https_origin' in active:
        need(value['outputs']['Origin'] == active['https_origin'])
    return raw, value


def record_terminal(context_path, digest):
    """ExecStopPost: record actual systemd exit only, never infer it from a file."""
    need(os.geteuid() == 0 and os.environ.get('SERVICE_RESULT') == 'success' and
         os.environ.get('EXIT_CODE') == 'exited' and os.environ.get('EXIT_STATUS') == '0')
    invocation = os.environ.get('INVOCATION_ID', '')
    need(re.fullmatch('[a-f0-9]{32}', invocation))
    path = Path(context_path); secure(path)
    raw = path.read_bytes(); need(hashlib.sha256(raw).hexdigest() == digest)
    active = json.loads(raw); directory = ROOT / 'installers' / active['bundle_sha256']
    need(path == directory / 'context.json' and active['scope'] == 'private-azd-install-v1')
    secure(ACTIVE); need(ACTIVE.read_bytes() == raw)
    secure(directory / 'bundle.json')
    need(hashlib.sha256((directory / 'bundle.json').read_bytes()).hexdigest() == active['bundle_sha256'])
    complete_raw, _ = completion(directory, active)
    proof = dict(scope='private-azd-install-terminal-success', context_sha256=digest,
                 bundle_sha256=active['bundle_sha256'], completion_sha256=hashlib.sha256(complete_raw).hexdigest(),
                 invocation=invocation, service_result='success', exit_code='exited', exit_status='0')
    exclusive(directory / 'terminal-success.json', json.dumps(proof, sort_keys=True).encode())


def status(bundle_sha):
    need(ACTIVE.exists())
    secure(ACTIVE); active = json.loads(ACTIVE.read_bytes())
    need(active['bundle_sha256'] == bundle_sha)
    unit = 'azd-santa-install-' + bundle_sha[:16] + '.service'
    values = dict(line.split('=', 1) for line in command(['systemctl', 'show', unit,
        '--property=LoadState,ActiveState,SubState,Result,ExecMainStatus,InvocationID']).splitlines() if '=' in line)
    need(values.get('LoadState') in ('loaded', 'not-found'))
    directory = ROOT / 'installers' / bundle_sha
    complete = directory / 'complete.json'
    result = dict(scope='private-azd-install-observation', bundle_sha256=bundle_sha, unit=unit,
                  state=values.get('ActiveState', 'unknown'), substate=values.get('SubState', 'unknown'), result=values.get('Result'),
                  invocation=values.get('InvocationID'), completion=None)
    if values['LoadState'] == 'loaded' and values.get('ActiveState') == 'failed':
        # A loaded failed unit wins, even if a stale success artifact exists.
        code = FAILURE_CODES.get(values.get('ExecMainStatus'))
        if (code and values.get('Result') == 'exit-code'
                and re.fullmatch('[a-f0-9]{32}', values.get('InvocationID', ''))):
            context_path = directory / 'context.json'
            try:
                secure(context_path)
                if context_path.read_bytes() == ACTIVE.read_bytes():
                    result['failure_code'] = code
            except (OSError, ValueError):
                pass  # Unknown diagnostic provenance does not change the unit state.
        return result
    proof_path = directory / 'terminal-success.json'
    if proof_path.exists():
        # A currently failed unit always wins over retained completion/proof.
        if values['LoadState'] == 'loaded':
            need(values.get('Result') == 'success' and values.get('ExecMainStatus') == '0'
                 and values.get('ActiveState') != 'failed')
        secure(proof_path); proof = json.loads(proof_path.read_bytes())
        secure(directory / 'context.json'); context_raw = (directory / 'context.json').read_bytes()
        need(context_raw == ACTIVE.read_bytes())
        complete_raw, value = completion(directory, active)
        need(set(proof) == {'scope', 'context_sha256', 'bundle_sha256', 'completion_sha256', 'invocation', 'service_result', 'exit_code', 'exit_status'}
             and proof['scope'] == 'private-azd-install-terminal-success' and proof['context_sha256'] == hashlib.sha256(context_raw).hexdigest()
             and proof['bundle_sha256'] == bundle_sha and proof['completion_sha256'] == hashlib.sha256(complete_raw).hexdigest()
             and re.fullmatch('[a-f0-9]{32}', proof['invocation']) and proof['service_result'] == 'success'
             and proof['exit_code'] == 'exited' and proof['exit_status'] == '0')
        if values['LoadState'] == 'loaded': need(values.get('InvocationID') == proof['invocation'])
        command(['systemctl', 'is-active', 'azd-santa-runtime.service'])
        result.update(state='completed', substate='terminal-success', invocation=proof['invocation'], completion=value)
    else:
        need(values['LoadState'] == 'loaded')  # Missing proof after reboot stays unknown.
    return result


def ensure_guest_crypto():
    # Only the fresh Entra recipient runs under the installer's system Python.
    import importlib.util
    if importlib.util.find_spec('cryptography') is None:
        apt = ['/usr/bin/apt-get', '-o', 'DPkg::Lock::Timeout=60', '-o', 'Acquire::Retries=1']
        for action in (['update', '-q'], ['install', '-y', '--no-install-recommends', 'python3-cryptography']):
            subprocess.run(apt + action, check=True, capture_output=True, timeout=300,
                           env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'DEBIAN_FRONTEND': 'noninteractive'},
                           umask=0o022)
        importlib.invalidate_caches()
    # Import the actual primitives before issuing any key. Broken installs fail closed.
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def recipient(digest):
    # Guest prerequisites must be present before the fresh job is reserved.
    from cryptography.hazmat.primitives import serialization as encoding
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    public = key.public_key().public_bytes(encoding.Encoding.DER, encoding.PublicFormat.SubjectPublicKeyInfo)
    kid = hashlib.sha256(public).hexdigest()
    exclusive(Path('/run') / ('azd-santa-' + kid + '.key'),
              key.private_bytes(encoding.Encoding.DER, encoding.PrivateFormat.PKCS8, encoding.NoEncryption()))
    return dict(scope='private-entra-recipient', bundle_sha256=digest,
                public_key=base64.b64encode(public).decode('ascii'))


def run(value):
    need(os.geteuid() == 0 and set(value) <= {'mode', 'bundle_sha256', 'archive_sha256', 'index', 'count', 'data',
                                           'target', 'https_origin', 'https_endpoint', 'entra_enabled', 'entra_envelope', 'recipient_sha256'})
    os.umask(0o077)
    digest = value['bundle_sha256']; need(re.fullmatch('[a-f0-9]{64}', digest))
    ROOT.mkdir(mode=0o700, exist_ok=True); secure(ROOT)
    mode = value['mode']; need(mode in ('chunk', 'submit', 'observe', 'recipient'))
    enabled = value.get('entra_enabled', False)
    need(type(enabled) is bool and ('entra_envelope' in value) == (enabled and mode == 'submit'))
    if mode == 'recipient':
        need(enabled)
    if 'recipient_sha256' in value:
        need(enabled and mode == 'observe' and re.fullmatch('[a-f0-9]{64}', value['recipient_sha256']))
    if enabled and mode == 'submit':
        need('https_origin' in value and type(value['entra_envelope']) is dict)
    if ACTIVE.exists():
        secure(ACTIVE); old = json.loads(ACTIVE.read_bytes())
        need(old['bundle_sha256'] == digest and mode != 'recipient')
        if mode in ('submit', 'observe'):
            need(('entra_envelope' in old) == enabled)
        if mode == 'submit' or (enabled and mode == 'observe'):
            need(old['target'] == value['target'] and old.get('https_origin') == value.get('https_origin')
                 and old.get('https_endpoint') == value.get('https_endpoint'))
            if enabled and mode == 'submit':
                need(old['entra_envelope'] == value['entra_envelope'])
            if 'recipient_sha256' in value:
                need(old['entra_envelope']['kid_sha256'] == value['recipient_sha256'])
        if mode in ('submit', 'observe'): return status(digest)
    else:
        need(not Path('/etc/systemd/system/azd-santa-runtime.service').exists())
        if mode == 'observe':
            return dict(scope='private-azd-install-observation', bundle_sha256=digest, state='not-installed', substate='absent', completion=None)
    uploads = ROOT / 'install-uploads'; uploads.mkdir(mode=0o700, exist_ok=True); secure(uploads)
    source_folder = uploads / digest; source_folder.mkdir(mode=0o700, exist_ok=True); secure(source_folder)
    archive = value['archive_sha256']; need(re.fullmatch('[a-f0-9]{64}', archive))
    folder = source_folder / archive; folder.mkdir(mode=0o700, exist_ok=True); secure(folder)
    if mode == 'chunk':
        index, count, data = value['index'], value['count'], value['data']
        need(type(index) is int and type(count) is int and 0 <= index < count <= 64
             and type(data) is str and 0 < len(data) <= 24576 and re.fullmatch('[A-Za-z0-9+/=]+', data))
        path = folder / ('chunk-' + str(index))
        if path.exists(): secure(path); need(path.read_text() == data)
        else: exclusive(path, data.encode('ascii'))
        return dict(scope='private-azd-install-chunk', bundle_sha256=digest, index=index, count=count)
    count = value['count']; need(type(count) is int and 1 <= count <= 64)
    joined = ''.join((folder / ('chunk-' + str(i))).read_text() for i in range(count))
    compressed = base64.b64decode(joined, validate=True)
    need(len(compressed) <= 1024 * 1024 and hashlib.sha256(compressed).hexdigest() == archive)
    import io
    with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as stream: raw = stream.read(2 * 1024 * 1024 + 1)
    need(len(raw) <= 2 * 1024 * 1024 and hashlib.sha256(raw).hexdigest() == digest)
    package = json.loads(raw); need(set(package) == {'scope', 'files'} and package['scope'] == 'private-azd-source-v1' and set(package['files']) == FILES)
    def verified_body(metadata):
        need(set(metadata) == {'sha256', 'base64'})
        body = base64.b64decode(metadata['base64'], validate=True)
        need(len(body) <= 256 * 1024 and hashlib.sha256(body).hexdigest() == metadata['sha256'])
        return body

    if enabled:
        # Use the same IMDS and origin checks as the job, from the exact
        # digest-verified bundle, before issuing a key or admitting submission.
        need('https_origin' in value and 'target' in value)
        installer = {'__name__': 'private_install'}
        body = verified_body(package['files']['private_install.py'])
        exec(compile(body, 'private_install.py', 'exec'), installer)
        installer['attest_guest'](value)
        need(not (ROOT / ('private-runtime-' + value['target']['EnvironmentName'])).exists())
    # Fresh-host admission: no existing runtime/data is repurposed or stopped.
    if Path('/var/lib/docker/volumes').exists() or (enabled and Path('/var/run/docker.sock').exists()):
        need(not command(['docker', '--host', 'unix:///var/run/docker.sock', 'ps', '--all', '--quiet']).strip())
        need(not command(['docker', '--host', 'unix:///var/run/docker.sock', 'volume', 'ls', '--quiet']).strip())
    if mode == 'recipient':
        ensure_guest_crypto()
        return dict(recipient(digest), vm_instance_id=value['target']['VmInstanceId'])
    base = ROOT / 'installers'; base.mkdir(mode=0o700, exist_ok=True); secure(base)
    selected = base / digest
    if not selected.exists():
        selected.mkdir(mode=0o700)
        exclusive(selected / 'bundle.json', raw)
    secure(selected)
    need((selected / 'bundle.json').read_bytes() == raw)
    for name, metadata in package['files'].items():
        body = verified_body(metadata)
        if (selected / name).exists(): secure(selected / name); need((selected / name).read_bytes() == body)
        else: exclusive(selected / name, body, 0o644)
    context = dict(scope='private-azd-install-v1', bundle_sha256=digest, target=value['target'])
    need(('https_origin' in value) == ('https_endpoint' in value))
    if 'https_origin' in value:
        need(type(value['https_origin']) is str and re.fullmatch(
            r'https://santa-[a-f0-9]{16}-[a-z0-9-]{2,32}-vm\.[a-z0-9]{2,32}\.cloudapp\.azure\.com', value['https_origin']))
        need(type(value['https_endpoint']) is dict)
        context['https_origin'] = value['https_origin']
        context['https_endpoint'] = value['https_endpoint']
    if enabled:
        context['entra_envelope'] = value['entra_envelope']
    context_raw = json.dumps(context, sort_keys=True).encode()
    # Never leave a fixed context file blocking a fresh Entra retry before
    # reservation. Publish the complete record exclusively, then only observe.
    if enabled:
        pending = ROOT / ('pending-' + os.urandom(16).hex())
        exclusive(pending, context_raw)
        try:
            os.link(pending, ACTIVE)
            sync_directory(ROOT)
        finally:
            pending.unlink()
        exclusive(selected / 'context.json', context_raw)
    else:
        exclusive(selected / 'context.json', context_raw)
        exclusive(ACTIVE, context_raw)
    unit = 'azd-santa-install-' + digest[:16]
    recorder = '/usr/bin/python3 -I ' + str(selected / 'private_install_transport.py') + ' --record-terminal ' + str(selected / 'context.json') + ' ' + hashlib.sha256(context_raw).hexdigest()
    command(['systemd-run', '--no-block', '--unit=' + unit, '--property=Type=oneshot', '--property=RemainAfterExit=no',
             '--property=ExecStopPost=' + recorder,
             '--property=Restart=no', '--property=RuntimeMaxSec=6300', '--property=TimeoutStartSec=6300',
             '--property=UMask=0077', '/usr/bin/python3', '-I', str(selected / 'private_install.py'),
             '--context', str(selected / 'context.json'), '--sha256', hashlib.sha256(context_raw).hexdigest()])
    return status(digest)


if __name__ == '__main__':
    try:
        import sys
        if len(sys.argv) == 4 and sys.argv[1] == '--record-terminal':
            record_terminal(sys.argv[2], sys.argv[3])
        else:
            need(len(sys.argv) == 1)
            value = json.loads(base64.b64decode(os.environ['AZD_PRIVATE_INSTALL_COMMAND'], validate=True))
            print('SANTA_PRIVATE_INSTALL_JSON:' + json.dumps(run(value), separators=(',', ':')))
    except BaseException:
        raise SystemExit('Private install state requires inspection; same job and data retained. Do not replay initialization.') from None
