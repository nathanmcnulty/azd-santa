"""Guest side of the one-source HTTPS pilot window."""
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re

# The controller embeds the same held-readiness source used for certificate trials.
import held_https_readiness as held

UNIT = 'azd-santa-pilot-https-application.service'
UNIT_PATH = Path('/run/systemd/system') / UNIT

def cancellation(attempt):
    return UNIT_PATH.with_name('azd-santa-https-cancel-' + attempt)


def source_network(source):
    address = ipaddress.IPv4Address(source)
    held.require(str(address) == source and address.is_global and not address.is_multicast
                 and not address.is_reserved, 'One canonical global source IPv4 address is required.')
    return str(address) + '/32'


def render(request, edge):
    facts, state = request['facts'], Path(request['state'])
    host = facts['Fqdn']
    cert = state / 'acme/certificates/acme-v02.api.letsencrypt.org-directory' / host / (host + '.crt')
    network = source_network(request['source_ipv4'])
    seconds, attempt = request['seconds'], request['attempt']
    held.require(type(seconds) is int and 120 <= seconds <= 1800 and re.fullmatch('[a-f0-9]{32}', attempt),
                 'Invalid application window limit or attempt.')
    data = edge.configuration(facts, state, phase='production')
    server = data['apps']['http']['servers']['https']
    server['routes'][0]['match'][0]['remote_ip'] = {'ranges': [network]}
    server['automatic_https']['disable_certificates'] = True
    data['apps']['tls'] = {'certificates': {'load_files': [{
        'certificate': cert.as_posix(), 'key': cert.with_suffix('.key').as_posix()}]}}
    config = Path('/etc/azd-santa-https/pilot') / ('application-' + attempt + '.json')
    # Include systemd's maximum termination grace inside the requested deadline.
    unit = edge.unit_text(request['binary'], config, state, port=443, runtime_max_seconds=seconds-15)
    expiry = request['expires_unix']
    held.require(type(expiry) is int and 0 < expiry < 4102444800, 'Invalid application expiration.')
    unit = unit.replace('Type=exec', 'Type=exec\nTimeoutStartSec=15\nExecCondition=/usr/bin/test ! -e '
                        + cancellation(attempt).as_posix(), 1)
    command = request['binary'] + ' run --config ' + config.as_posix()
    held.require([line for line in unit.splitlines() if line.startswith('ExecStart=')] == ['ExecStart=' + command],
                 'Unexpected application start command; cannot enforce deadline.')
    # systemd requires doubled dollars for literal shell expansion.
    deadline = (f"""/bin/sh -ec 'remain=$$(({expiry}-$$("/usr/bin/date" +%%s)-5)); """
                f"""test "$$remain" -gt 0; exec /usr/bin/timeout --kill-after=5s "$$remain" {command}'""")
    unit = unit.replace('ExecStart=' + command, 'ExecStart=' + deadline, 1)
    return config, json.dumps(data, sort_keys=True).encode(), unit.encode(), cert


def exclusive(path, body):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, 'wb') as stream:
        os.fchmod(stream.fileno(), 0o644)
        stream.write(body)
        stream.flush()
        os.fsync(stream.fileno())


def application(request):
    import sys

    facts = request['facts']
    identity = held.metadata()
    held.require(identity['vmId'].lower() == facts['VmInstanceId']
                 and identity['resourceId'].lower() == facts['VmId'].lower(), 'Selected guest identity changed.')
    for name in ('https_edge.py', 'prepare_https_proxy.py'):
        source = Path(request['binary']).with_name(name)
        held.check_file(source, request['files'][str(source)], 0o644)
    sys.path.insert(0, str(Path(request['binary']).parent))
    import https_edge as edge

    config, data, unit, cert = render(request, edge)
    result = dict(action=request['action'], vm_instance_id=facts['VmInstanceId'])
    ctl = '/usr/bin/systemctl'
    cancelled = cancellation(request['attempt'])
    if request['action'] == 'start':
        held.require(not os.path.lexists(cancelled), 'The selected application attempt was cancelled.')
        held.require(datetime.now(timezone.utc).timestamp() + 10 < request['expires_unix'],
                     'The application window deadline has passed.')
        held.observe(request)
        certificate = held.stored_certificate(request)
        held.require(datetime.fromisoformat(certificate['certificate_expires_utc']).timestamp()
                     > datetime.now(timezone.utc).timestamp() + request['seconds'],
                     'The stored certificate expires during this window.')
        held.command('/usr/bin/openssl', 'verify', '-purpose', 'sslserver', '-verify_hostname',
                     facts['Fqdn'], '-untrusted', str(cert), str(cert))
        held.require(held.command(ctl, 'is-active', 'azd-santa-runtime.service') == 'active'
                     and held.command('/usr/bin/curl', '--noproxy', '*', '--max-time', '4', '--silent',
                     '--output', '/dev/null', '--write-out', '%{http_code}',
                     'http://127.0.0.1:8000/accounts/login/') == '200', 'Private application is not ready.')
        # This fixed, runtime-only unit is the cross-command exclusive reservation.
        exclusive(UNIT_PATH, unit)
        exclusive(config, data)
        held.command('/usr/bin/systemd-tmpfiles', '--create', '/etc/tmpfiles.d/azd-santa-https-lock.conf')
        held.command(ctl, 'daemon-reload')
        loaded = dict(line.split('=', 1) for line in held.command(ctl, 'show', UNIT, '--all',
            '--property=LoadState,FragmentPath,DropInPaths,NeedDaemonReload,User,Restart').splitlines())
        held.require(loaded == dict(LoadState='loaded', FragmentPath=str(UNIT_PATH), DropInPaths='',
                     NeedDaemonReload='no', User='azd-santa-https', Restart='no'),
                     'The bounded application unit has unexpected overrides.')
        held.command('/usr/sbin/runuser', '-u', 'azd-santa-https', '--', request['binary'],
                     'validate', '--config', str(config))
        held.command(ctl, 'start', held.FIREWALL_UNIT)
        held.require(edge.verify_firewall(443)['maximum_connections'] == 16, 'Guest TCP cap is unavailable.')
        held.command(ctl, 'start', UNIT)
        held.require(held.command(ctl, 'is-active', UNIT) == 'active', 'Application HTTPS did not start.')
        result['certificate'] = certificate
    elif request['action'] == 'stop':
        try:
            exclusive(cancelled, b'cancelled\n')
        except FileExistsError:
            held.check_file(cancelled, held.sha256(b'cancelled\n'), 0o644)
        if os.path.lexists(UNIT_PATH):
            held.check_file(UNIT_PATH, held.sha256(unit), 0o644)
            held.command(ctl, 'stop', UNIT)
            held.require(not held.command('/usr/bin/ss', '-Hlt', 'sport = :443'), 'TCP443 is still bound.')
            UNIT_PATH.unlink()
            held.command(ctl, 'daemon-reload')
        if os.path.lexists(config):
            held.check_file(config, held.sha256(data), 0o644)
            config.unlink()
        held.require(not held.command('/usr/bin/ss', '-Hlt', 'sport = :443'), 'TCP443 is still bound.')
    else:
        raise ValueError('Unsupported application guest action.')
    return result
