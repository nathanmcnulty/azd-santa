"""Opt-in pinned Caddy loopback test; no Azure, ACME or native-device claim."""
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone

from test_https_edge import edge, facts
import probe_held_https as held_probe
import held_https_readiness as readiness


@unittest.skipUnless(os.environ.get('SANTA_CADDY_EXE'), 'Set SANTA_CADDY_EXE for pinned binary proof')
class ActualHeaders(unittest.TestCase):
    def test_spoofed_headers_removed_and_fixed_https_metadata_survives(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        binary = Path(os.environ['SANTA_CADDY_EXE'])
        lock = json.loads(edge.candidate.LOCK.read_bytes())
        expected = lock['windowsAmd64Validation' if os.name == 'nt' else 'linuxAmd64']['binarySha256']
        self.assertEqual(hashlib.sha256(binary.read_bytes()).hexdigest(), expected)

        calls = []
        unavailable = threading.Event()
        class Echo(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if unavailable.is_set():
                    self.close_connection = True
                    return
                if self.path == '/santa/?slow':
                    time.sleep(.5)
                    self.close_connection = True
                    return
                if self.path == '/santa/?maintenance':
                    self.send_response(503)
                    self.end_headers()
                    self.wfile.write(b'Maintenance')
                    return
                calls.append(self.path)
                body = json.dumps(dict(self.headers)).encode()
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_POST = do_GET

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(('127.0.0.1', 0), Echo)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            key = ec.generate_private_key(ec.SECP256R1())
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Santa loopback test')])
            now = datetime.now(timezone.utc)
            host = facts()['Fqdn']
            cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                    .public_key(key.public_key()).serial_number(x509.random_serial_number())
                    .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(minutes=5))
                    .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), False)
                    .sign(key, hashes.SHA256()))
            (state / 'cert.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            (state / 'key.pem').write_bytes(key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            (state / 'cert.json').write_bytes(b'{}')
            with self.assertRaises(ValueError):
                readiness.check_companions(state / 'cert.pem')
            (state / 'cert.json').write_bytes(b'{"sans":["localhost"]}')
            (state / 'cert.key').write_bytes(ec.generate_private_key(ec.SECP256R1()).private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            with self.assertRaises(ssl.SSLError):
                readiness.check_companions(state / 'cert.pem')
            (state / 'cert.key').write_bytes((state / 'key.pem').read_bytes())
            readiness.check_companions(state / 'cert.pem')
            config = edge.configuration(facts(), '/private', certificate='/private/cert.pem', key='/private/key.pem')
            config['storage']['root'] = str(state / 'storage')
            config['logging'] = {'logs': {'default': {'writer': {'output': 'discard'}}}}
            config['apps']['tls']['certificates']['load_files'][0] = {
                'certificate': str(state / 'cert.pem'), 'key': str(state / 'key.pem')}
            with socket.socket() as reservation:
                reservation.bind(('127.0.0.1', 0))
                port = reservation.getsockname()[1]
            listener = config['apps']['http']['servers']['https']
            listener['listen'] = ['127.0.0.1:' + str(port)]
            listener['routes'][0]['handle'][-1]['upstreams'][0]['dial'] = '127.0.0.1:' + str(server.server_port)
            path = state / 'config.json'
            path.write_text(json.dumps(config))
            process = subprocess.Popen([str(binary), 'run', '--config', str(path)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                ctx = ssl.create_default_context(cafile=str(state / 'cert.pem'))
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                deadline = time.monotonic() + 10
                while True:
                    try:
                        raw = socket.create_connection(('127.0.0.1', port), timeout=2)
                        break
                    except OSError:
                        if process.poll() is not None or time.monotonic() > deadline:
                            self.fail('Pinned loopback Caddy failed to start')
                        time.sleep(.05)
                with ctx.wrap_socket(raw, server_hostname=host) as connection:
                    connection.sendall(('GET / HTTP/1.1\r\nHost: ' + host + '\r\nConnection: close\r\n'
                        'X-Forwarded-Proto: http\r\nX-Forwarded-Host: attacker\r\n'
                        'X-Forwarded-For: attacker\r\nX-Forwarded-Unknown: attacker\r\n'
                        'Forwarded: for=attacker\r\nX-Azd-Santa-Client-IP: attacker\r\nX-Auth-User: attacker\r\n\r\n').encode())
                    response = http.client.HTTPResponse(connection)
                    response.begin()
                    self.assertEqual(response.status, 200)
                    headers = {k.lower(): v for k, v in json.loads(response.read(65536)).items()}
                self.assertEqual(headers['host'], 'localhost')
                self.assertEqual(headers['x-forwarded-host'], host)
                self.assertEqual(headers['x-forwarded-proto'], 'https')
                for header in ('x-forwarded-for', 'x-forwarded-unknown', 'forwarded', 'x-azd-santa-client-ip', 'x-auth-user'):
                    self.assertNotIn(header, headers)
                self.assertEqual(len(calls), 1)
                process.terminate()
                process.wait(timeout=10)
                import device_https
                device = 'AABBCCDD-1111-4111-8111-AABBCCDDEEFF'
                selected = dict(facts=facts(), state='/private', destination='10.247.0.4', source='1.1.1.1/32')
                def request(method, url, source='127.0.0.1'):
                    raw = socket.create_connection(('127.0.0.1', port), timeout=5, source_address=(source, 0))
                    with ctx.wrap_socket(raw, server_hostname=host) as connection:
                        connection.sendall((f'{method} {url} HTTP/1.1\r\nHost: {host}\r\n'
                            'Connection: close\r\nContent-Length: 0\r\nCookie: synthetic\r\n'
                            'Authorization: synthetic\r\nZentral-Authorization: Bearer synthetic\r\n\r\n').encode())
                        response = http.client.HTTPResponse(connection)
                        response.begin()
                        return response.status, response.read(65536)

                url = f'/public/santa/sync/preflight/{device}'
                for portal, enrolled in [(False, device), (True, None), (True, device)]:
                    sync = device_https.configuration(dict(selected, portal=portal), enrolled)
                    sync['storage'], sync['logging'] = config['storage'], config['logging']
                    sync['apps']['tls'] = config['apps']['tls']
                    endpoint = sync['apps']['http']['servers']['https']
                    endpoint['listen'] = listener['listen']
                    for route in endpoint['routes'][:-1]:
                        route['match'][0]['remote_ip']['ranges'] = ['127.0.0.1/32']
                        route['handle'][-1]['transport']['response_header_timeout'] = '200ms'
                        route['handle'][-1]['upstreams'] = listener['routes'][0]['handle'][-1]['upstreams']
                    if portal:
                        endpoint['errors']['routes'][0]['match'][0]['remote_ip']['ranges'] = ['127.0.0.1/32']
                    if portal and enrolled:
                        # Caddy can start before the application binds its socket.
                        cold = http.server.HTTPServer(('127.0.0.1', 0), Echo, bind_and_activate=False)
                        self.addCleanup(cold.server_close)
                        cold.server_bind()
                        for route in endpoint['routes'][:-1]:
                            route['handle'][-1]['upstreams'] = [{'dial': f'127.0.0.1:{cold.server_port}'}]
                    path.write_text(json.dumps(sync))
                    process = subprocess.Popen([str(binary), 'run', '--config', str(path)],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    deadline = time.monotonic() + 10
                    while True:
                        try:
                            with socket.create_connection(('127.0.0.1', port), timeout=2):
                                break
                        except OSError:
                            if process.poll() is not None or time.monotonic() > deadline:
                                self.fail('Persistent Caddy failed to start')
                            time.sleep(.05)

                    if portal and enrolled:
                        self.assertEqual(request('GET', '/accounts/login/')[0], 503)
                        cold.server_activate()
                        threading.Thread(target=cold.serve_forever, daemon=True).start()
                        self.addCleanup(cold.shutdown)
                    blocked = [('GET', url), ('POST', '/accounts/login/'), ('POST', '/accounts/entra/callback/'),
                               ('POST', url.replace(device, 'other')), ('GET', '/accounts/users/'),
                               ('GET', '/api/santa/'), ('GET', '/metrics/'), ('POST', '/santa/sync/preflight/other')]
                    if enrolled:
                        for stage in device_https.STAGES:
                            code, raw = request('POST', f'/public/santa/sync/{stage}/{device}')
                            self.assertEqual(code, 200)
                            headers = {k.lower(): v for k, v in json.loads(raw).items()}
                            self.assertEqual(headers['zentral-authorization'], 'Bearer synthetic')
                            self.assertNotIn('cookie', headers)
                            self.assertNotIn('authorization', headers)
                    else:
                        blocked.append(('POST', url))
                    if portal:
                        callback = '/accounts/entra/callback/?code=synthetic&state=sample'
                        for method, page in [('GET', '/accounts/login/?recovery=1'), ('GET', callback),
                                             ('GET', '/'), ('GET', '/static_whitenoise/test.css'),
                                             ('POST', '/santa/configurations/1/update/'), ('POST', '/accounts/logout/')]:
                            code, raw = request(method, page)
                            self.assertEqual(code, 200, page)
                            headers = {k.lower(): v for k, v in json.loads(raw).items()}
                            self.assertEqual(headers['cookie'], 'synthetic')
                            self.assertNotIn('zentral-authorization', headers)
                            self.assertNotIn('authorization', headers)
                        self.assertEqual(calls[-6:-3], ['/accounts/login/?recovery=0', callback, '/santa/'])
                        # Pinned Zentral mounts target details and event feeds under targets/.
                        for page in ('/santa/targets/', '/santa/targets/binary/example/',
                                     '/santa/targets/bundle/example/', '/santa/targets/metabundle/example/',
                                     '/santa/targets/certificate/example/events/',
                                     '/santa/targets/teamid/example/events/fetch/'):
                            self.assertEqual(request('GET', page)[0], 200, page)
                            self.assertEqual(calls[-1], page)
                    else:
                        blocked.extend([('GET', '/'), ('GET', '/santa/'), ('GET', '/accounts/login/')])
                    count = len(calls)
                    if sys.platform.startswith('linux'):
                        self.assertEqual(request('GET', '/accounts/login/', '127.0.0.2')[0], 421)
                        self.assertEqual(request('POST', url, '127.0.0.2')[0], 421)
                    for method, target in blocked:
                        self.assertEqual(request(method, target)[0], 421, target)
                    self.assertEqual(len(calls), count)
                    if portal:
                        self.assertEqual(request('GET', '/santa/?maintenance'), (503, b'Maintenance'))
                        unavailable.set()
                        for page in ('/', '/accounts/login/', '/santa/'):
                            status, body = request('GET', page)
                            self.assertEqual(status, 503, page)
                            self.assertIn(b'15;url=/accounts/login/', body)
                        for method, page in [('GET', '/accounts/entra/callback/?code=example'),
                                             ('POST', '/santa/'), ('POST', url)]:
                            status, body = request(method, page)
                            self.assertIn(status, (421, 502))
                            self.assertNotIn(b'refresh', body)
                        unavailable.clear()
                        self.assertEqual(request('GET', '/accounts/login/')[0], 200)
                    if portal:
                        status, body = request('GET', '/santa/?slow')
                        self.assertEqual(status, 503)
                        self.assertIn(b'15;url=/accounts/login/', body)
                    process.terminate()
                    process.wait(timeout=10)
                count = len(calls)
                # Actual handler proof uses a synthetic certificate on loopback;
                # it neither contacts ACME nor qualifies public certificate trust.
                held = edge.held_configuration(facts(), '/private', phase='staging')
                held['storage'] = config['storage']
                held['logging'] = config['logging']
                validation_path = state / 'held-acme.json'
                validation_path.write_text(json.dumps(held))
                validation = subprocess.run([str(binary), 'validate', '--config', str(validation_path)],
                    capture_output=True, timeout=20)
                self.assertEqual(validation.returncode, 0, 'Pinned ACME profile provisioning failed')
                held['apps']['tls'] = config['apps']['tls']
                held_server = held['apps']['http']['servers']['https']
                held_server['listen'] = ['127.0.0.1:' + str(port)]
                held_server['automatic_https']['disable_certificates'] = True
                path.write_text(json.dumps(held))
                process = subprocess.Popen([str(binary), 'run', '--config', str(path)],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                deadline = time.monotonic() + 10
                while True:
                    try:
                        with socket.create_connection(('127.0.0.1', port), timeout=2):
                            pass
                        break
                    except OSError:
                        if process.poll() is not None or time.monotonic() > deadline:
                            self.fail('Held loopback Caddy failed to start')
                        time.sleep(.05)
                proof = held_probe.probe(host, '127.0.0.1', port, ctx)
                self.assertEqual(proof['http_status'], 503)
                self.assertEqual(proof['certificate_sha256'], cert.fingerprint(hashes.SHA256()).hex())
                with self.assertRaises(ssl.SSLCertVerificationError):
                    held_probe.probe(host, '127.0.0.1', port, ssl.create_default_context())
                with self.assertRaises(ssl.SSLError):
                    held_probe.probe('wrong-host.invalid', '127.0.0.1', port, ctx)
                self.assertEqual(len(calls), count)
            finally:
                if process.poll() is None:
                    process.terminate()
                process.wait(timeout=10)


if __name__ == '__main__':
    unittest.main()
