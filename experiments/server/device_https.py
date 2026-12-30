"""Persistent HTTPS for the existing one-Mac Monitor enrollment. Original Unlicense."""
import copy
import ipaddress
import json
from pathlib import Path
import uuid

import held_https_readiness as held
import https_edge

UNIT = 'azd-santa-pilot-https-device.service'
CONFIG = '/etc/azd-santa-https/pilot/device.json'
STAGES = ('preflight', 'ruledownload', 'eventupload', 'postflight')


def configuration(request, hardware_uuid):
    destination = ipaddress.IPv4Address(request['destination'])
    held.require(destination in ipaddress.IPv4Network('10.247.0.0/27')
                 and 4 <= int(destination) % 256 < 31, 'Expected the private VM interface')
    config = held.application_config(request)
    server = config['apps']['http']['servers']['https']
    routes = server['routes']
    base = routes.pop(0)
    portal = request.get('portal', False)
    held.require(type(portal) is bool and (portal or hardware_uuid is not None), 'Select a listener mode')

    def route(methods, paths, strip):
        item = copy.deepcopy(base)
        match, = item['match']
        match.update(method=methods, path=paths)
        handlers = item['handle']
        headers = next(h for h in handlers if h['handler'] == 'headers')
        headers['request']['delete'].extend(strip)
        routes.insert(-1, item)  # retain the terminal 421 for every other request
        return handlers

    if hardware_uuid is not None:
        device = uuid.UUID(hardware_uuid)
        held.require(device.int and str(device).upper() == hardware_uuid, 'Expected the saved hardware UUID')
        route(['POST'], [f'/public/santa/sync/{stage}/{device}' for stage in STAGES],
              ['Cookie', 'Authorization'])
    if portal:
        # Only a fresh navigation can safely retry while the VM is starting.
        entry = dict(base['match'][0], method=['GET'], path=['/', '/santa/', '/accounts/login/'],
                     vars={'{http.error.status_code}': ['502', '503', '504']})
        wait = dict(handler='static_response', status_code=503,
                    headers={'Content-Type': ['text/html; charset=utf-8'], 'Cache-Control': ['no-store'],
                             'Retry-After': ['15'], 'Referrer-Policy': ['no-referrer']},
                    body=('<!doctype html><meta http-equiv="refresh" content="15;url=/accounts/login/">'
                          '<title>Santa dashboard</title><h1>Santa dashboard unavailable</h1>'
                          '<p>The server may be starting. Retrying sign-in in 15 seconds.</p>'))
        server['errors'] = {'routes': [
            {'match': [entry], 'handle': [wait]},
            {'handle': [{'handler': 'static_response', 'status_code': '{http.error.status_code}'}]}]}
        strip = ['Authorization', 'Zentral-Authorization']
        # Send only the normal Entra login. Never forward the local recovery selector.
        login = route(['GET'], ['/accounts/login/'], strip)
        login.insert(0, {'handler': 'rewrite', 'uri': '/accounts/login/?recovery=0'})
        home = route(['GET', 'HEAD'], ['/'], strip)
        home.insert(0, {'handler': 'rewrite', 'uri': '/santa/'})
        route(['GET', 'HEAD'], ['/accounts/entra/callback/', '/static/*', '/static_whitenoise/*'], strip)
        route(['GET', 'HEAD', 'POST'], ['/accounts/logout/', '/santa/', '/santa/configurations/*',
                                      '/santa/targets/*', '/santa/ballots/*', '/santa/machine/*',
                                      '/santa/machines/*'], strip)
    return config


def unit(request):
    text = https_edge.unit_text(request['binary'], CONFIG, request['state'], port=443)
    return text.replace('Santa bounded HTTPS edge', 'Santa device sync').replace(
        'Restart=no', 'Restart=on-failure\nRestartSec=15s').replace(
        '[Unit]\n', '[Unit]\nConflicts=' + held.HELD_UNIT + '\nAfter=' + held.HELD_UNIT + '\n')


def render(request, hardware_uuid):
    return {CONFIG: json.dumps(configuration(request, hardware_uuid), sort_keys=True).encode(),
            str(Path('/etc/systemd/system') / UNIT): unit(request).encode()}


def guest(request, hardware_uuid, action):
    import os
    import pwd
    import time

    facts = request['facts']
    identity = held.metadata()
    held.require(identity['vmId'].lower() == facts['VmInstanceId']
                 and identity['resourceId'].lower() == facts['VmId'].lower(), 'VM identity changed')
    held.require(action in ('start', 'stop', 'check'), 'Invalid sync operation')
    files = render(request, hardware_uuid)
    account = pwd.getpwnam('azd-santa-https')
    ctl = '/usr/bin/systemctl'
    if action == 'start':
        held.observe(request)
        held.checked_certificate(request)
        held.command(ctl, 'start', held.FIREWALL_UNIT)
        held.require(https_edge.verify_firewall(443)['maximum_connections'] == 16, 'Missing TCP budget')
        for name, data in files.items():
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(data)
                stream.flush()
                os.fchown(fd, 0, account.pw_gid if name == CONFIG else 0)
                os.fchmod(fd, 0o640 if name == CONFIG else 0o644)
                os.fsync(fd)
        held.command(ctl, 'daemon-reload')
    for name, data in files.items():
        path = Path(name)
        info = path.lstat()
        held.require(path.resolve(strict=True) == path and info.st_uid == 0 and not info.st_mode & 0o022
                     and path.read_bytes() == data, 'Device service files changed')
    props = held.unit_properties(UNIT)
    held.require(props['User'] == account.pw_name, 'Unexpected service user')
    if action == 'stop':
        held.command(ctl, 'disable', '--now', UNIT)
        held.require(not held.command('/usr/bin/ss', '-Hlt', 'sport = :443'), 'Device listener still active')
        for name in files:
            Path(name).unlink()
        held.command(ctl, 'daemon-reload')
    else:
        if action == 'start':
            held.command(ctl, 'enable', '--now', UNIT)
        for _ in range(20):
            lines = held.command('/usr/bin/ss', '-Hlnt', 'sport = :443').splitlines()
            if len(lines) == 1 and lines[0].split()[3] == request['destination'] + ':443':
                break
            time.sleep(0.25)
        else:
            raise ValueError('No selected listener')
        props = held.unit_properties(UNIT)
        held.require(props['ActiveState'] == 'active' and props['UnitFileState'] == 'enabled'
                     and https_edge.verify_firewall(443)['maximum_connections'] == 16, 'Device listener unavailable')
        held.checked_certificate(request)
    if action == 'check':
        import socket
        from datetime import datetime, timezone
        import ssl

        with socket.create_connection(('127.0.0.1', 8000), timeout=5):
            pass
        leaf = held.checked_certificate(request)
        starts = held.command('/usr/bin/openssl', 'x509', '-in', str(held.certificate_path(request)),
                              '-noout', '-startdate')
        held.require(starts.startswith('notBefore='), 'Certificate date missing')
        issued = datetime.fromtimestamp(ssl.cert_time_to_seconds(starts.split('=', 1)[1]), timezone.utc)
        expiry = datetime.fromisoformat(leaf['certificate_expires_utc'])
        held.require(issued < expiry, 'Invalid certificate')
        archive = 'off'
        if Path('/var/lib/azd-santa-policy').exists():
            timer = held.command(ctl, 'is-active', 'azd-santa-policy.timer')
            result = held.command(ctl, 'show', 'azd-santa-policy.service', '--property=Result', '--value')
            archive = 'ready' if timer == 'active' and result == 'success' else 'failed'
        return dict(action=action, vm_instance_id=facts['VmInstanceId'], **leaf,
                    renewal_due=datetime.now(timezone.utc) >= expiry - (expiry - issued)/3, backup=archive)
    return dict(action=action, vm_instance_id=facts['VmInstanceId'])


def script(facts, action, window):
    import base64
    import gzip

    request = dict(held.render_request(facts), source=window['source'], destination=window['destination'],
                   portal=window.get('portal', False))
    files = {name: Path(__file__).with_name(name).read_text() for name in
             ('held_https_readiness.py', 'device_https.py', 'https_edge.py', 'prepare_https_proxy.py')}
    payload = json.dumps([files, request, window['uuid'], action]).encode()
    data = base64.b64encode(gzip.compress(payload)).decode()
    program = f"""set -eu
umask 077
/usr/bin/python3 -I -B - <<'DEVICE'
import base64,gzip,json,sys,tempfile
from pathlib import Path
files,request,device,action=json.loads(gzip.decompress(base64.b64decode('{data}')))
with tempfile.TemporaryDirectory(dir='/run') as folder:
 for name,body in files.items():
  (Path(folder)/name).write_text(body)
 sys.path.insert(0,folder)
 import device_https
 result=device_https.guest(request,device,action)
 print('SANTA_HELD_READY:'+json.dumps(result))
DEVICE
"""
    held.require(len(program) < 64000, 'Guest program too large')
    return program


def control(facts, read, put, invoke, record, nsg, subnet, window, action):
    import copy
    import time
    import certificate_ingress as ingress

    def plan():
        view = copy.deepcopy(read(nsg))
        current = ingress.policy(view, nsg, subnet)
        rules = current['properties']['securityRules']
        if action in ('stop', 'check') and len(rules) == 2:
            # Reconstruct the single owned deny rule and independently derive
            # the only policy this command can remove. Never trust saved NSG JSON.
            deny = copy.deepcopy(rules[1])
            deny['properties']['priority'] = 100
            view['properties']['securityRules'] = [deny]
        intent = ingress.plan(facts, view, read(subnet), read(facts['NicId']))
        allow = intent['temporary']['properties']['securityRules'][0]
        allow['name'] = 'allow-santa-device-' + facts['VmInstanceId']
        allow['properties']['sourceAddressPrefix'] = held.public_source(window['source'])
        if action != 'start':
            held.require(current == intent['temporary'] or (action == 'stop' and current == intent['original']),
                         'Unexpected active policy')
        return intent

    held.require(action in ('start', 'check', 'stop'), 'Unsupported operation')
    intent = plan()
    window['destination'] = intent['temporary']['properties']['securityRules'][0]['properties']['destinationAddressPrefix']
    if action == 'stop':
        ingress.restore(intent, read, put)
        invoke('stop')
    elif action == 'check':
        return invoke('check')
    else:
        record('device-intent', intent)
        invoke('start')
        try:
            held.require(read(facts['VmId'])['properties']['vmId'].lower() == facts['VmInstanceId'] and plan() == intent,
                         'Selected deployment changed')
            held.require(put(nsg, intent['temporary'], intent['opening_etag']) in (200, 201, 202),
                         'Device ingress unconfirmed')
            deadline = time.monotonic()+45
            while ingress.settled(read, intent, deadline)[0] != intent['temporary']:
                held.require(time.monotonic() < deadline, 'Device ingress timed out')
                time.sleep(2)
            invoke('check')
        except BaseException:
            try:
                ingress.restore(intent, read, put)
            finally:
                invoke('stop')
            raise
    return dict(action=action, source=window['source'], vm_instance_id=facts['VmInstanceId'])
