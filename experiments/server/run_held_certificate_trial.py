"""Original Unlicense. Run one held certificate window on the selected Azure VM."""
from datetime import datetime
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import sys
import time
import urllib.error
import urllib.request
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import certificate_ingress as ingress
import application_window_guest as application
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


def application_intent(intent, source):
    rule = intent['temporary']['properties']['securityRules'][0]
    rule['properties']['sourceAddressPrefix'] = application.source_network(source)
    return intent


def run(facts, directory, mode='issue', *, source=None, seconds=None):
    app = mode in ('application', 'close-application')
    close = mode == 'close-application'
    if close:
        parameters = json.loads((directory / 'application.json').read_text())
        source, seconds = parameters['source_ipv4'], parameters['seconds']
        ingress.require(json.loads((directory / 'endpoint.json').read_text()) == facts,
                        'Saved endpoint differs from the selected VM.')
    elif app:
        parameters = dict(source_ipv4=source, seconds=seconds, attempt=uuid.uuid4().hex,
                          expires_unix=int(time.time()) + seconds)
    if app:
        application.source_network(source)
        ingress.require(type(seconds) is int and 120 <= seconds <= 1800, 'Application timeout is outside pilot bounds.')
    deadline = time.monotonic() + seconds if app else None
    def selected_intent():
        value = ingress.plan(facts, read(nsg), read(subnet), read(facts['NicId']))
        return application_intent(value, source) if app else value

    ingress.require(mode in ('issue', 'renew', 'application', 'close-application'), 'Unsupported certificate trial mode.')
    candidate.validate_facts(facts)
    subscription = facts['SubscriptionId']
    group = 'rg-azd-santa-vm-' + facts['EnvironmentName']
    instance = facts['VmInstanceId']
    base = facts['VmId'].split('/providers/')[0] + '/providers/Microsoft.Network/'
    nsg = base + 'networkSecurityGroups/nsg-santa-lab'
    subnet = base + 'virtualNetworks/vnet-santa-lab/subnets/host'
    selected_paths = {nsg, subnet, facts['NicId'], facts['VmId']}
    cli = arm.resolve_cli()

    def record(name, value):
        prefix = 'reconcile-' + uuid.uuid4().hex + '-' if close and name not in ('application-closed', 'ingress-open-observed') else ''
        with (directory / (prefix + name + '.json')).open('x', encoding='utf-8') as output:
            json.dump(value, output, sort_keys=True)
            output.flush()
            os.fsync(output.fileno())
        if os.name != 'nt':
            descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)

    def closed_proof():
        proof = {'guest_stopped': True, 'ingress_verified_closed': True, 'attempt': parameters['attempt']}
        path = directory / 'application-closed.json'
        if path.exists():
            ingress.require(json.loads(path.read_text()) == proof, 'Saved terminal proof differs.')
        else:
            record('application-closed', proof)
        return proof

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
        rules = body['properties']['securityRules']
        if app and len(rules) == 2:
            ingress.require(not close and not (directory / 'close-requested.json').exists()
                            and time.monotonic() + 15 < deadline,
                            'The selected application window has insufficient time remaining.')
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
        if app:
            import base64
            request = {**guest.render_request(facts), **parameters, 'action': action}
            token = base64.b64encode(json.dumps(request).encode()).decode()
            source_text = guest.source_bytes(guest.__file__).decode()
            source_text = source_text[:source_text.index("if __name__ == '__main__':")]
            application_text = guest.source_bytes(application.__file__).decode().replace(
                'import held_https_readiness as held', 'held = sys.modules[__name__]')
            script = ("set -eu\n/usr/bin/python3 -I -B - '" + token + "' <<'SANTA_APPLICATION_PY'\n"
                      + source_text + application_text
                      + "\nprint('SANTA_HELD_READY:'+json.dumps(application(json.loads(base64.b64decode(sys.argv[1],validate=True)))) )"
                      + "\nSANTA_APPLICATION_PY\n")
        else:
            script = guest.render_script(facts, action, mode)
        nonce = 'SANTA_CERTIFICATE_GUEST_DONE:' + uuid.uuid4().hex
        script += f"printf '%s\\n' '{nonce}'\n"
        name = f'{action}-{uuid.uuid4().hex}.sh' if app else f'{action}-held.sh'
        path = directory / name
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
        if action == 'start' and app:
            expected['certificate'] = validate_previous(proof['certificate'])
        if action == 'start' and mode == 'renew':
            expected['previous_certificate'] = validate_previous(proof['previous_certificate'])
        ingress.require(proof == expected, 'Guest trial evidence differs from the selection.')
        record('guest-' + action, proof)
        return proof

    if close:
        try:
            with (directory / 'close-requested.json').open('x') as output:
                json.dump({'attempt': parameters['attempt']}, output)
                output.flush()
                os.fsync(output.fileno())
        except FileExistsError:
            ingress.require(json.loads((directory / 'close-requested.json').read_text()) ==
                            {'attempt': parameters['attempt']}, 'Another attempt owns closure.')
        ingress.require(read(facts['VmId'])['properties']['vmId'].lower() == instance, 'Selected VM changed.')
        invoke_guest('stop')
        intent_file = directory / 'ingress-intent.json'
        if not intent_file.exists():
            ingress.require(ingress.policy(read(nsg), nsg, subnet) == selected_intent()['original'],
                            'Original owned policy is not verified.')
            return closed_proof()
        saved = json.loads(intent_file.read_text())
        # Reconstruct the only allowed write from current topology and the saved
        # original policy. Never use a caller-supplied URL or an arbitrary NSG body.
        view = read(nsg)
        original = {**view, 'properties': {**view['properties'], **saved['original']['properties']}}
        expected = application_intent(ingress.plan(facts, original, read(subnet), read(facts['NicId'])), source)
        ingress.require(all(saved[key] == expected[key] for key in ('resource_id','subnet_id','original','temporary')),
                        'Saved ingress intent does not match the exact owned pilot policy.')
        current, _ = ingress.settled(read, saved, time.monotonic() + 45)
        original_outcome = directory / 'ingress-outcome.json'
        observed_path = directory / 'ingress-open-observed.json'
        observed = {'opening_etag': saved['opening_etag']}
        if current == saved['temporary'] and not observed_path.exists():
            # Persist the observed opening before the first restore submission.
            record('ingress-open-observed', observed)
        if observed_path.exists():
            ingress.require(json.loads(observed_path.read_text()) == observed, 'Saved ingress observation differs.')
        verified = observed_path.exists() or (
            original_outcome.exists() and json.loads(original_outcome.read_text()).get('verified_closed') is True) or (
            (directory / 'application-closed.json').exists() and
            json.loads((directory / 'application-closed.json').read_text()).get('attempt') == parameters['attempt'])
        ingress.restore(saved, read, put)
        record('ingress-outcome', {'guest_stopped': True, 'verified_closed': verified})
        ingress.require(verified, 'NSG opening is still uncertain. Preserve the attempt and resolve the Azure operation.')
        return closed_proof()

    if app:
        record('application', parameters)
    record('endpoint', facts)
    endpoint = directory / 'endpoint.json'
    digest = hashlib.sha256(endpoint.read_bytes()).hexdigest()
    ingress.require(read(facts['VmId'])['properties']['vmId'].lower() == instance, 'The selected VM instance changed.')
    intent = selected_intent()

    def observe(previous, expected_certificate=None):
        probe_deadline = min(deadline, time.monotonic() + 150) if app else time.monotonic() + 150
        unchanged = None
        while time.monotonic() < probe_deadline:
            try:
                result = (probe.observe(endpoint, digest, application=True) if app
                          else probe.observe(endpoint, digest))
            except (OSError, http.client.RemoteDisconnected):
                time.sleep(3)
                continue
            if app:
                ingress.require(result['certificate_sha256'] == expected_certificate['certificate_sha256'],
                                'Trusted endpoint returned a different leaf.')
                record('certificate', result)
                print('Trusted one-source HTTPS window is open. Press Ctrl+C to close early.', file=sys.stderr, flush=True)
                try:
                    while time.monotonic() < deadline:
                        time.sleep(min(2, max(0, deadline-time.monotonic())))
                except KeyboardInterrupt:
                    pass
                return result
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
        raise TimeoutError('Trusted HTTPS did not return the held response during the certificate window.')

    try:
        started = invoke_guest('start')
        ingress.require(read(facts['VmId'])['properties']['vmId'].lower() == instance
                        and selected_intent() == intent
                        and (not app or time.monotonic() + 15 < deadline),
                        'Selected VM or network changed while preparing the held listener.')
        return ingress.run(intent, read, put, lambda: observe(started.get('previous_certificate'), started.get('certificate')), record)
    finally:
        invoke_guest('stop')
        outcome = directory / 'ingress-outcome.json'
        if app and outcome.exists() and json.loads(outcome.read_text()).get('verified_closed') is True:
            closed_proof()


if __name__ == '__main__':
    try:
        mode = sys.argv[2] if len(sys.argv) > 2 else 'issue'
        options = dict(source=sys.argv[3], seconds=int(sys.argv[4])) if mode == 'application' else {}
        result = run(json.load(sys.stdin), Path(sys.argv[1]), mode, **options)
        print(json.dumps(result, sort_keys=True))
    except Exception:
        raise SystemExit('Certificate trial failed or is uncertain. Inspect this attempt directory and the selected NSG before another action.') from None
