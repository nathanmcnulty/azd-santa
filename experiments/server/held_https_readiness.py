"""Original Unlicense. Check staged certificate service readiness without starting it."""
import base64
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import sys
import urllib.request


HELD_UNIT = 'azd-santa-pilot-https-held.service'
FIREWALL_UNIT = 'azd-santa-https-firewall-443.service'


def require(value, message):
    if not value:
        raise ValueError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def source_bytes(path):
    return Path(path).read_bytes().replace(b'\r\n', b'\n')


def render_request(facts):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import https_edge as edge
    from prepare_held_https import BINARY_DIR, CONFIG, STATE, UNIT_DIR

    binary = BINARY_DIR / 'caddy'
    script = BINARY_DIR / 'https_edge.py'
    config = edge.held_configuration(facts, STATE, phase='production')
    raw = {
        str(CONFIG): json.dumps(config, sort_keys=True).encode(),
        str(CONFIG.with_name('endpoint.json')): json.dumps(facts, sort_keys=True).encode(),
        str(UNIT_DIR / HELD_UNIT): edge.unit_text(binary, CONFIG, STATE, port=443, runtime_max_seconds=300).encode(),
        str(UNIT_DIR / FIREWALL_UNIT): edge.firewall_unit_text(script, port=443).encode(),
        '/etc/tmpfiles.d/azd-santa-https-lock.conf': edge.lock_tmpfiles_text().encode(),
    }
    for name in ('https_edge.py', 'prepare_https_proxy.py'):
        raw[str(BINARY_DIR / name)] = source_bytes(Path(__file__).with_name(name))
    files = {path: sha256(content) for path, content in raw.items()}
    lock = json.loads(edge.candidate.LOCK.read_bytes())
    files[str(binary)] = lock['linuxAmd64']['binarySha256']
    return dict(facts=facts, files=files, state=str(STATE), binary=str(binary))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def metadata():
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    request = urllib.request.Request('http://169.254.169.254/metadata/instance/compute?api-version=2021-02-01',
                                     headers={'Metadata': 'true'})
    with opener.open(request, timeout=3) as response:
        raw = response.read(65537)
    require(len(raw) <= 65536, 'Guest metadata exceeded the response bound.')
    return json.loads(raw)


def check_file(path, digest, mode):
    info = path.lstat()
    require(path == path.resolve(strict=True) and stat.S_ISREG(info.st_mode) and info.st_uid == 0
            and stat.S_IMODE(info.st_mode) == mode and 0 < info.st_size <= 80 * 1024**2,
            'A staged HTTPS file is not protected.')
    for parent in path.parents:
        info = parent.lstat()
        require(info.st_uid == 0 and stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o022,
                'A staged HTTPS parent is not protected.')
    if path.suffix == '.py':
        observed = sha256(source_bytes(path))
    else:
        with path.open('rb') as data:
            observed = hashlib.file_digest(data, 'sha256').hexdigest()
    require(observed == digest, 'A staged HTTPS file differs from the deployment source.')


def command(*arguments):
    result = subprocess.run(arguments, check=True, capture_output=True, text=True, timeout=10)
    require(len(result.stdout) <= 8192, 'Guest command exceeded the response bound.')
    return result.stdout.strip()


def unit_properties(unit, drop_in=''):
    fields = 'LoadState,ActiveState,UnitFileState,FragmentPath,DropInPaths,NeedDaemonReload,RuntimeMaxUSec,User'
    raw = command('/usr/bin/systemctl', 'show', unit, '--all', '--property=' + fields)
    properties = dict(line.split('=', 1) for line in raw.splitlines())
    require(properties['LoadState'] == 'loaded' and properties['FragmentPath'] == '/etc/systemd/system/' + unit
            and properties['DropInPaths'] == drop_in and properties['NeedDaemonReload'] == 'no',
            'The loaded HTTPS unit has an unexpected source, override, or pending reload.')
    return properties


def observe(request):
    import pwd

    facts = request['facts']
    identity = metadata()
    require(identity['vmId'].lower() == facts['VmInstanceId'] and identity['resourceId'].lower() == facts['VmId'].lower()
            and identity['subscriptionId'].lower() == facts['SubscriptionId'], 'Guest identity does not match the selected endpoint.')
    for path, digest in request['files'].items():
        check_file(Path(path), digest, 0o755 if path == request['binary'] else 0o644)

    state = Path(request['state'])
    account = pwd.getpwnam('azd-santa-https')
    require(account.pw_uid != 0 and account.pw_gid != 0, 'The HTTPS service account must be unprivileged.')
    for folder in (state, state / 'acme', state / 'logs'):
        info = folder.lstat()
        require(folder == folder.resolve(strict=True) and stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700
                and info.st_uid == account.pw_uid and info.st_gid == account.pw_gid, 'HTTPS state is not private to the service account.')
    held = unit_properties(HELD_UNIT)
    require(held['ActiveState'] == 'inactive' and held['UnitFileState'] == 'disabled' and held['RuntimeMaxUSec'] == '5min'
            and held['User'] == account.pw_name, 'The held unit is not stopped, disabled, and time-bounded.')
    firewall = unit_properties(FIREWALL_UNIT)
    require(firewall['ActiveState'] in ('inactive', 'active') and firewall['UnitFileState'] == 'static',
            'The firewall unit has an unexpected state.')
    require(not os.path.lexists('/etc/systemd/system/azd-santa-pilot-https-application.service'), 'An application HTTPS unit is present.')
    require(not command('/usr/bin/ss', '-Hlt', 'sport = :443'), 'The selected guest already has a TCP443 listener.')
    return dict(scope='santa-held-https-readiness-v1', vm_instance_id=facts['VmInstanceId'], fqdn=facts['Fqdn'],
                binary_sha256=request['files'][request['binary']], held_unit='disabled', tcp443='unbound',
                acme_empty=not any((state / 'acme').iterdir()))


def stored_certificate(request):
    import pwd

    path = certificate_path(request)
    account = pwd.getpwnam('azd-santa-https')
    for asset in (path, path.with_suffix('.key'), path.with_suffix('.json')):
        info = asset.lstat()
        require(asset == asset.resolve(strict=True) and stat.S_ISREG(info.st_mode) and info.st_uid == account.pw_uid
                and not info.st_mode & 0o022 and 0 < info.st_size <= 65536, 'The selected certificate state is not protected.')
    lines = command('/usr/bin/openssl', 'x509', '-in', str(path), '-noout', '-fingerprint', '-sha256', '-enddate').splitlines()
    fields = dict(line.split('=', 1) for line in lines)
    fingerprint = fields.get('sha256 Fingerprint', fields.get('SHA256 Fingerprint', '')).replace(':', '').lower()
    require(re.fullmatch('[a-f0-9]{64}', fingerprint) and 'notAfter' in fields, 'The selected stored leaf is unavailable.')
    expiry_utc = datetime.fromtimestamp(ssl.cert_time_to_seconds(fields['notAfter']), timezone.utc)
    return dict(certificate_sha256=fingerprint, certificate_expires_utc=expiry_utc.isoformat())


def public_source(source):
    network = ipaddress.IPv4Network(source)
    ip = network.network_address
    require(str(network) == source and network.prefixlen == 32 and ip.is_global
            and not ip.is_multicast and not ip.is_reserved and not ip.is_loopback
            and ip not in ipaddress.IPv4Network('192.0.0.0/24'),
            'One explicit public IPv4 /32 is required.')
    return source


def certificate_path(request):
    host = request['facts']['Fqdn']
    return Path(request['state']) / 'acme/certificates/acme-v02.api.letsencrypt.org-directory' / host / (host + '.crt')


def application_config(request):
    import https_edge

    host = request['facts']['Fqdn']
    path = certificate_path(request)
    data = https_edge.configuration(request['facts'], request['state'], phase='production')
    data['apps']['tls'] = {'certificates': {'load_files': [
        {'certificate': str(path), 'key': str(path.with_suffix('.key'))}]}}
    server = data['apps']['http']['servers']['https']
    server['automatic_https']['disable_certificates'] = True
    server['listen'] = [str(ipaddress.IPv4Address(request['destination'])) + ':443']
    match = server['routes'][0]['match']
    require(match == [{'host': [host]}], 'Unexpected application route.')
    match[0]['remote_ip'] = {'ranges': [public_source(request['source'])]}
    return data


def window_paths(request):
    owner = request['window']
    require(re.fullmatch('[a-f0-9]{32}', owner), 'Invalid window identifier.')
    folder = Path('/run/systemd/system') / (HELD_UNIT + '.d')
    return folder / (owner + '.json'), folder / (owner + '.conf')


def checked_certificate(request):
    leaf = stored_certificate(request)
    path = str(certificate_path(request))
    san = command('/usr/bin/openssl', 'x509', '-in', path, '-noout', '-ext', 'subjectAltName')
    host = request['facts']['Fqdn']
    require(san.splitlines()[-1].strip() == 'DNS:' + host, 'Expected the exact issued hostname.')
    command('/usr/bin/openssl', 'verify', '-purpose', 'sslserver', '-verify_hostname', host,
            '-untrusted', path, path)
    return leaf


def can_issue(request):
    # Caddy may have saved its ACME account before an order failed. Preserve it.
    # Any certificate storage, even partial or a dangling link, needs inspection.
    try:
        (Path(request['state']) / 'acme/certificates').lstat()
    except FileNotFoundError:
        return True
    return False


def check_companions(path):
    metadata = json.loads(path.with_suffix('.json').read_bytes())
    require(isinstance(metadata, dict) and metadata, 'Invalid certificate metadata.')
    # Check the pair in memory on the guest. Never prompt or emit key material.
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(path, path.with_suffix('.key'), password=b'')


def certificate_status(request):
    proof = observe(request)
    if proof['acme_empty'] or can_issue(request):
        return dict(proof, can_issue=True)
    leaf = checked_certificate(request)
    check_companions(certificate_path(request))
    start = command('/usr/bin/openssl', 'x509', '-in', str(certificate_path(request)), '-noout', '-startdate')
    require(start.startswith('notBefore='), 'Missing certificate start time.')
    issued = datetime.fromtimestamp(ssl.cert_time_to_seconds(start.split('=', 1)[1]), timezone.utc)
    expiry = datetime.fromisoformat(leaf['certificate_expires_utc'])
    require(issued < expiry, 'Invalid certificate lifetime.')
    # Let Caddy decide actual eligibility. This only limits when to try.
    due = expiry - (expiry - issued) / 3
    return dict(proof, **leaf, renew_after_utc=due.isoformat(timespec='microseconds'))


def stage_window(request):
    checked_certificate(request)
    config, override = window_paths(request)
    data = application_config(request)
    config.parent.mkdir(mode=0o755)
    config.parent.chmod(0o755)
    with config.open('x') as output:
        json.dump(data, output)
    config.chmod(0o644)
    # A root read cannot establish traversal through the runtime parents.
    subprocess.run(['/usr/bin/python3', '-I', '-B', '-c',
                    'import sys; open(sys.argv[1], "rb").read()', str(config)],
                   user='azd-santa-https', group='azd-santa-https', extra_groups=[],
                   stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=10)
    # Keep the immutable held unit and its RuntimeMaxSec. Bound the stop
    # grace period too, including when the controller is lost.
    with override.open('x') as output:
        output.write('[Service]\nTimeoutStopSec=1s\nExecStart=\nExecStart=' + request['binary'] + ' run --config ' + str(config) + '\n')
    command('/usr/bin/systemctl', 'daemon-reload')
    unit = unit_properties(HELD_UNIT, str(override))
    require(unit['RuntimeMaxUSec'] == '5min' and unit['ActiveState'] == 'inactive'
            and unit['UnitFileState'] == 'disabled', 'Unexpected window unit state.')


def close_window(request):
    config, override = window_paths(request)
    if not config.exists() and not override.exists():
        # A failed preflight owns no service. Never stop another attempt.
        observe(request)
        return
    try:
        command('/usr/bin/systemctl', 'stop', HELD_UNIT)
    finally:
        try:
            override.unlink(missing_ok=True)
            config.unlink(missing_ok=True)
            # Leave any other drop-in intact and propagate the nonempty-directory error.
            config.parent.rmdir()
        finally:
            command('/usr/bin/systemctl', 'daemon-reload')
    if unit_properties(HELD_UNIT)['ActiveState'] == 'failed':
        command('/usr/bin/systemctl', 'reset-failed', HELD_UNIT)
    observe(request)


def trial_guest(request):
    action = request['action']
    result = dict(action=action, vm_instance_id=request['facts']['VmInstanceId'])
    if action == 'certificate-status':
        return certificate_status(request)
    if action == 'start':
        proof = observe(request)
        mode = request.get('mode', 'issue')
        if mode == 'issue':
            require(can_issue(request), 'Inspect existing certificate storage before issuance.')
        elif mode == 'restricted':
            require(not proof['acme_empty'], 'An issued certificate is required.')
        elif mode == 'renew':
            require(not proof['acme_empty'], 'A renewal trial requires an existing certificate.')
            result['previous_certificate'] = stored_certificate(request)
        else:
            raise ValueError('Unsupported certificate trial mode.')
        command('/usr/bin/systemd-tmpfiles', '--create', '/etc/tmpfiles.d/azd-santa-https-lock.conf')
        command('/usr/bin/systemctl', 'start', FIREWALL_UNIT)
        script_dir = str(Path(request['binary']).parent)
        sys.path.insert(0, script_dir)
        import https_edge
        require(https_edge.verify_firewall(443)['maximum_connections'] == 16, 'The kernel TCP cap is not enforced.')
        if mode == 'restricted':
            stage_window(request)
        command('/usr/bin/systemctl', 'start', HELD_UNIT)
        if mode == 'restricted':
            import time
            for _ in range(20):
                listeners = command('/usr/bin/ss', '-Hlnt', 'sport = :443').splitlines()
                if len(listeners) == 1 and listeners[0].split()[3] == request['destination'] + ':443':
                    break
                time.sleep(0.25)
            else:
                raise ValueError('Restricted listener unavailable.')
        require(command('/usr/bin/systemctl', 'is-active', HELD_UNIT) == 'active', 'The held unit did not start.')
    elif action == 'stop':
        facts = request['facts']
        identity = metadata()
        require(identity['vmId'].lower() == facts['VmInstanceId'] and identity['resourceId'].lower() == facts['VmId'].lower(),
                'Guest identity changed before trial cleanup.')
        if request.get('mode') == 'restricted':
            close_window(request)
            return result
        command('/usr/bin/systemctl', 'stop', HELD_UNIT)
        require(not command('/usr/bin/ss', '-Hlt', 'sport = :443'), 'TCP443 remains bound after stopping the held unit.')
    else:
        raise ValueError('Unsupported guest trial action.')
    return result


def render_script(facts, action=None, mode='issue', *, window=None):
    request = render_request(facts)
    if action is not None:
        request['action'] = action
        request['mode'] = mode
    if mode == 'restricted':
        request.update(window=window['id'], source=window['source'], destination=window['destination'])
    token = base64.b64encode(json.dumps(request, sort_keys=True).encode()).decode('ascii')
    source = source_bytes(__file__).decode('utf-8')
    return f"set -eu\n/usr/bin/python3 -I -B - '{token}' <<'SANTA_HELD_READY'\n{source}\nSANTA_HELD_READY\n"


if __name__ == '__main__':
    if len(sys.argv) == 2 and sys.argv[1] in ('render', 'render-status'):
        action = 'certificate-status' if sys.argv[1] == 'render-status' else None
        print(render_script(json.load(sys.stdin), action), end='')
    elif len(sys.argv) == 2:
        try:
            request = json.loads(base64.b64decode(sys.argv[1], validate=True))
            proof = trial_guest(request) if 'action' in request else observe(request)
            print('SANTA_HELD_READY:' + json.dumps(proof, separators=(',', ':')))
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            raise SystemExit(str(error)) from None
    else:
        raise SystemExit('Expected readiness render or guest request.')
