"""Original Unlicense. Run one held certificate window on the selected Azure VM."""
from datetime import datetime
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import signal
import sys
import time
import urllib.error
import urllib.request
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import certificate_ingress as ingress
import held_https_readiness as guest
from https_edge import candidate
import private_arm_adapter as arm
import probe_held_https as probe


def validate_previous(proof):
    if (set(proof) != {'certificate_sha256', 'certificate_expires_utc'} or
            not re.fullmatch('[a-f0-9]{64}', proof['certificate_sha256']) or
            datetime.fromisoformat(proof['certificate_expires_utc']).utcoffset() is None):
        raise ValueError('Stored certificate proof is incomplete.')
    return proof


def renewal_observed(previous, current):
    if previous['certificate_sha256'] == current['certificate_sha256']:
        return False
    if datetime.fromisoformat(current['certificate_expires_utc']) <= datetime.fromisoformat(previous['certificate_expires_utc']):
        raise ValueError('The new certificate does not extend the stored certificate lifetime.')
    return True


def run(facts, directory, mode='issue', source=None, device=None):
    ingress.require(mode in ('issue', 'renew', 'restricted', 'device'), 'Unsupported certificate trial mode.')
    candidate.validate_facts(facts)
    window = None
    if mode == 'device':
        import device_https
        window = dict(uuid=device['uuid'], source=guest.public_source(source), portal=device.get('portal', False))
    elif mode == 'restricted':
        window = dict(id=uuid.uuid4().hex, source=guest.public_source(source))
    else:
        ingress.require(source is None, 'Unexpected source on a certificate trial.')
    subscription = facts['SubscriptionId']
    group = 'rg-azd-santa-vm-' + facts['EnvironmentName']
    instance = facts['VmInstanceId']
    base = facts['VmId'].split('/providers/')[0] + '/providers/Microsoft.Network/'
    nsg = base + 'networkSecurityGroups/nsg-santa-lab'
    subnet = base + 'virtualNetworks/vnet-santa-lab/subnets/host'
    selected_paths = {nsg, subnet, facts['NicId'], facts['VmId']}
    cli = arm.resolve_cli()

    def record(name, value):
        with (directory / (name + '.json')).open('x', encoding='utf-8') as output:
            json.dump(value, output, sort_keys=True)
            output.flush()
            os.fsync(output.fileno())

    def token():
        result = arm.cached_cli(['account', 'get-access-token', '--subscription', subscription,
                                 '--resource', 'https://management.azure.com/'], 15, application=cli)
        ingress.require(result['tenant'] == facts['TenantId'] and result['subscription'] == subscription,
                        'Cached Azure authorization differs from the selected tenant or subscription.')
        return result['accessToken']

    def url(path):
        ingress.require(path in selected_paths, 'ARM read escaped the selected deployment.')
        version = '2024-11-01' if path == facts['VmId'] else '2024-05-01'
        return f'https://management.azure.com{path}?api-version={version}'

    def read(path):
        return arm.https('GET', url(path), None, token(), time.monotonic() + 15)

    def put(path, body, version):
        ingress.require(path == nsg, 'ARM write escaped the selected NSG.')
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), guest.NoRedirect())
        request = urllib.request.Request(url(path), method='PUT', data=json.dumps(body).encode(), headers={
            'Authorization': 'Bearer ' + token(), 'If-Match': version, 'Content-Type': 'application/json'})
        try:
            with opener.open(request, timeout=12) as response:
                return response.status
        except urllib.error.HTTPError as error:
            error.close()
            return error.code

    def invoke_guest(action):
        if mode == 'device':
            script = device_https.script(facts, action, window)
        else:
            script = guest.render_script(facts, action, mode, window=window)
        nonce = 'SANTA_CERTIFICATE_GUEST_DONE:' + uuid.uuid4().hex
        script += f"printf '%s\\n' '{nonce}'\n"
        path = directory / f'{action}-held.sh'
        with path.open('x', encoding='utf-8', newline='\n') as output:
            output.write(script)
        response = arm.bounded_cli(['vm', 'run-command', 'invoke', '--subscription', subscription, '--resource-group', group,
            '--name', 'vm-santa-lab', '--command-id', 'RunShellScript', '--scripts', '@' + path.as_posix()], 120, application=cli)
        rows = response['value']
        ingress.require(rows and all(row['code'].endswith('/succeeded') for row in rows), 'Guest trial action did not complete.')
        lines = [line for row in rows for line in row['message'].splitlines()]
        markers = [line for line in lines if line.startswith('SANTA_HELD_READY:')]
        ingress.require(len(markers) == 1 and lines.count(nonce) == 1 and lines.index(markers[0]) < lines.index(nonce),
                        'Guest trial action did not produce terminal evidence.')
        proof = json.loads(markers[0].split(':', 1)[1])
        expected = dict(action=action, vm_instance_id=instance)
        if action == 'check' and mode == 'device':
            expected.update(validate_previous({k: proof[k] for k in ('certificate_sha256','certificate_expires_utc')}))
            ingress.require(type(proof['renewal_due']) is bool and proof['backup'] in ('off','ready','failed'),
                            'Unexpected device health response')
            expected.update(renewal_due=proof['renewal_due'], backup=proof['backup'])
        if action == 'start' and mode == 'renew':
            expected['previous_certificate'] = validate_previous(proof['previous_certificate'])
        ingress.require(proof == expected, 'Guest trial evidence differs from the selection.')
        record('guest-' + action, proof)
        return proof

    record('endpoint', facts)
    endpoint = directory / 'endpoint.json'
    digest = hashlib.sha256(endpoint.read_bytes()).hexdigest()
    ingress.require(read(facts['VmId'])['properties']['vmId'].lower() == instance, 'The selected VM instance changed.')

    if mode == 'device':
        return device_https.control(facts, read, put, invoke_guest, record, nsg, subnet, window, device['action'])

    def network_plan():
        plan = ingress.plan(facts, read(nsg), read(subnet), read(facts['NicId']))
        if window:
            rule = plan['temporary']['properties']['securityRules'][0]
            rule['name'] = 'allow-santa-restricted-' + window['id']
            rule['properties']['sourceAddressPrefix'] = window['source']
        return plan

    intent = network_plan()
    if window:
        window['destination'] = intent['temporary']['properties']['securityRules'][0]['properties']['destinationAddressPrefix']

    def hold_open():
        remaining = int(deadline - time.monotonic())
        ingress.require(remaining > 0, 'Restricted window expired during preparation.')
        print(f"Restricted https://{facts['Fqdn']} from {source} for up to {remaining}s. Keep this process running.",
              file=sys.stderr, flush=True)
        time.sleep(remaining)
        return dict(fqdn=facts['Fqdn'], source=source, vm_instance_id=instance)

    def observe(previous):
        deadline = time.monotonic() + 150
        unchanged = None
        while time.monotonic() < deadline:
            try:
                result = probe.observe(endpoint, digest)
            except (OSError, http.client.RemoteDisconnected):
                time.sleep(3)
                continue
            if previous is None:
                record('certificate', result)
                return result
            observed = renewal_observed(previous, result)
            result.update(renewal_observed=observed, previous_certificate=previous)
            if observed:
                record('certificate', result)
                return result
            unchanged = result
            time.sleep(3)
        if unchanged is not None:
            record('certificate', unchanged)
            return unchanged
        if mode == 'issue':
            # The order can finish during shutdown. The caller verifies closure
            # before checking the stored leaf; this is not a successful probe.
            return {'probe_timeout': True}
        raise TimeoutError('Trusted HTTPS did not return the held response during the certificate window.')

    try:
        deadline = time.monotonic() + 240
        started = invoke_guest('start')
        ingress.require(read(facts['VmId'])['properties']['vmId'].lower() == instance
                        and network_plan() == intent,
                        'Selected VM or network changed while preparing the held listener.')
        if window:
            ingress.require(time.monotonic() < deadline, 'Restricted window expired before opening.')
            return ingress.run(intent, read, put, hold_open, record)
        return ingress.run(intent, read, put, lambda: observe(started.get('previous_certificate')), record)
    finally:
        invoke_guest('stop')


def maintain(selected, directory):
    """Only renew a currently running, exact device service. Never start an idle one."""
    def step(action):
        folder = directory / action
        folder.mkdir(mode=0o700)
        if action == 'renew':
            return run(selected['facts'], folder, 'renew')
        return run(selected['facts'], folder, 'device', selected['source'],
                   dict(selected['device'], action=action))

    before = step('check')
    ingress.require(before['backup'] != 'failed', 'Policy backup failed')
    if not before['renewal_due']:
        return before
    step('stop')
    renewal = step('renew')
    # Failed or ambiguous network closure raises inside the trial. Never reopen in that case.
    ingress.require(renewal['http_status'] == 503 and
                    renewal['previous_certificate']['certificate_sha256'] == before['certificate_sha256'],
                    'Certificate changed unexpectedly')
    step('start')
    ingress.require(renewal['renewal_observed'] and renewal_observed(renewal['previous_certificate'], renewal),
                    'Certificate not renewed. Existing service resumed.')
    return dict(action='renewed', certificate_expires_utc=renewal['certificate_expires_utc'])


if __name__ == '__main__':
    try:
        mode = sys.argv[2] if len(sys.argv) > 2 else 'issue'
        if mode == 'restricted':
            def terminate(*_):
                raise InterruptedError('Restricted window interrupted.')
            signal.signal(signal.SIGTERM, terminate)
            ingress.require(len(sys.argv) == 4, 'Supply exactly one source.')
        if mode == 'device':
            selected = json.load(sys.stdin)
            if selected['device']['action'] == 'maintain':
                result = maintain(selected, Path(sys.argv[1]))
            else:
                result = run(selected['facts'], Path(sys.argv[1]), mode, selected['source'], selected['device'])
        else:
            result = run(json.load(sys.stdin), Path(sys.argv[1]), mode, sys.argv[3] if mode == 'restricted' else None)
        print(json.dumps(result, sort_keys=True))
    except Exception:
        raise SystemExit('Certificate trial failed or is uncertain. Inspect this attempt directory and the selected NSG before another action.') from None
