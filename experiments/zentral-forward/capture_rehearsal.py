"""Exercise the unchanged installer and real systemd cold-capture path on hosted Linux."""
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import threading
import time

from rehearse import (APPS, BASE, ORIGIN, SEED, SERVER, command, compose, ids, manage,
                     need, readiness, santa, stage_runtime)

ROOT = Path('/var/lib/azd-santa-qualification')
UNIT = Path('/etc/systemd/system/azd-santa-runtime.service')
METADATA = '169.254.169.254'
TARGET = {'VmId': '/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/'
          'rg-azd-santa-vm-synthetic/providers/Microsoft.Compute/virtualMachines/vm-santa-lab',
          'VmInstanceId': '22222222-2222-4222-8222-222222222222'}


class SyntheticMetadata(BaseHTTPRequestHandler):
    def do_GET(self):
        if (self.path != '/metadata/instance/compute?api-version=2021-02-01'
                or self.headers.get('Metadata') != 'true'):
            self.send_error(404)
            return
        body = json.dumps({'resourceId': TARGET['VmId'], 'vmId': TARGET['VmInstanceId']}).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def backup_evidence(control):
    """Safe CI projection. Never surface environment, paths, IDs, raw stderr or keys."""
    files = [*control.glob('backup-caller-*/failed.json'), *control.glob('backup-*/maintenance-failed.json')]
    for path in sorted(files, key=lambda item: item.stat().st_mtime_ns):
        value = json.loads(path.read_text())
        print('SANTA_CAPTURE_STAGE:' + json.dumps({key: value.get(key) for key in
            ('stage', 'error_type', 'command_exit_code', 'automatic_replay')}, sort_keys=True), flush=True)
    for prefix in ('backup-caller-', 'backup-'):
        for folder in sorted(control.glob(prefix + '*')):
            if prefix == 'backup-' and folder.name.startswith('backup-caller-'):
                continue
            steps = sorted(folder.glob('stage-*.json'))
            if steps:
                print('SANTA_CAPTURE_LAST_STAGE:' + json.dumps(json.loads(steps[-1].read_bytes())), flush=True)


def rehearse_capture(prepared, work, image):
    need(work.is_relative_to(ROOT) and Path('/run/systemd/system').is_dir() and not UNIT.exists(),
         'Use a fresh disposable systemd Docker runner')
    work.mkdir(mode=0o700)
    source = work / 'source'
    source.mkdir(mode=0o700)
    for name in ('runtime_service.py', 'cold_backup.py', 'native_snapshot.py', 'worker_lifecycle.py',
                 'prepare_zentral_eval.py', 'test_live_zentral.py'):
        shutil.copyfile(SERVER / name, source / name)
    command(['ip', 'addr', 'add', METADATA + '/32', 'dev', 'lo'])
    server = None
    runtime = work / 'runtime'
    config = runtime / 'compose.json'
    control = runtime / 'runtime-service'
    try:
        server = HTTPServer((METADATA, 80), SyntheticMetadata)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        upstream = prepared / ('zentral-' + BASE['commit'])
        stage_runtime.stage(upstream, SERVER / 'dependency-images.lock.json', runtime, image, https_origin=ORIGIN)
        command(manage(config, 'operator_security_store', 'fresh'))
        command(manage(config, 'shell', '--no-imports', '-c', SEED))
        command(compose(config) + ['create', '--no-build', '--no-recreate', '--pull', 'never', *APPS])
        policies = {'policy': 'operator_mfa.py', 'recovery': 'operator_recovery.py',
                    'sealed': 'sealed_setup.py', 'admission': 'santa_admission.py'}
        controller = ['/usr/bin/python3', '-I', str(source / 'runtime_service.py')]
        arguments = [item for key, name in policies.items()
                     for item in ('--' + key + '-sha256', hashlib.sha256((SERVER / name).read_bytes()).hexdigest())]
        command(controller + ['prepare', '--compose', str(config), '--destination', str(control), *arguments])
        manifest = control / 'manifest.json'
        selected = ['--manifest', str(manifest), '--sha256', hashlib.sha256(manifest.read_bytes()).hexdigest()]
        command(controller + ['admission-bind-fresh', *selected])
        command(controller + ['install', *selected, '--enable-now'], seconds=470)
        readiness()
        before = ids(config, (*APPS, 'db', 'redis', 'rabbitmq', 'elastic'))
        key = work / 'recipient.pem'
        public = work / 'recipient.der'
        command(['openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:3072', '-out', str(key)],
                capture=True)
        command(['openssl', 'pkey', '-in', str(key), '-pubout', '-outform', 'DER', '-out', str(public)])
        backup = controller + ['backup', *selected, '--vm-id', TARGET['VmId'], '--vm-instance-id', TARGET['VmInstanceId'],
                              '--recipient-public-der', str(public), '--destination', str(work / 'capture'),
                              '--maximum-bytes', str(512 * 1024**2), '--seconds', '900']

        def launch(label):
            return subprocess.run(['systemd-run', '--wait', '--unit=santa-capture-fixture-' + label,
                '--property=Type=oneshot', '--property=TimeoutStartSec=1100', '--property=UMask=0077', *backup],
                capture_output=True, timeout=1130, check=False).returncode

        rejected = launch('empty')
        reports = list(control.glob('backup-caller-*/failed.json'))
        need(rejected == 1 and len(reports) == 1
             and json.loads(reports[0].read_bytes())['stage'] == 'search-inventory'
             and not (control / 'backup-request.json').exists() and ids(config, before) == before,
             'Database-only seed did not leave the original unmodified at the search gate')
        santa.run(config, runtime/'seeded-fixture.json', True)
        wait = time.monotonic()+60
        while True:
            count = command(compose(config) + ['exec', '-T', 'web', 'python', '-I', '-S', '-c',
                "import json,urllib.request; print(len(json.load(urllib.request.urlopen('http://elastic:9200/_cat/indices?format=json',timeout=3))))"],
                capture=True).strip()
            if count.isdigit() and int(count) > 0:
                break
            need(time.monotonic() < wait, 'Synthetic Santa event never indexed')
            time.sleep(2)
        # Discard caller output. Observe only retained, separately read receipts.
        command(['systemd-run', '--no-block', '--unit=santa-capture-fixture-indexed',
                 '--property=Type=oneshot', '--property=TimeoutStartSec=1100', '--property=UMask=0077', *backup])
        end = time.monotonic()+1100
        while not list(control.glob('backup-caller-*/complete.json')):
            need(set(control.glob('backup-caller-*/failed.json')) == set(reports),
                 'Indexed native capture retained a failure')
            need(time.monotonic() < end, 'Indexed native capture terminal receipt unavailable')
            time.sleep(2)
        request = json.loads((control/'backup-request.json').read_text())
        operation = control/('backup-'+request['operation_id'])
        encrypted = work/'capture'/'backup.sealed'
        receipt = json.loads((work/'capture'/'complete.json').read_text())
        with encrypted.open('rb') as data:
            need(hashlib.file_digest(data, 'sha256').hexdigest() == receipt['ciphertext_sha256'], 'Ciphertext readback differs')
        need((operation/'maintenance-complete.json').is_file() and
             (operation/'snapshot'/'native-complete.json').is_file(), 'Missing native or maintenance completion')
        command(controller + ['backup-resume', *selected], seconds=480)
        readiness()
        need(ids(config, before) == before, 'Resume changed original container identities')
        return {'database_only_seed_rejected_before_stop': True, 'actual_native_snapshot': True,
                'ciphertext_readback_verified': True, 'original_systemd_resume_verified': True,
                'observed_without_caller_response': True}
    finally:
        backup_evidence(control)
        if UNIT.is_file():
            command(['systemctl', 'disable', '--now', UNIT.name], seconds=440)
            UNIT.unlink()
            command(['systemctl', 'daemon-reload'])
        if config.is_file():
            command(compose(config) + ['down', '--volumes', '--timeout', '45'], seconds=150)
        if server:
            server.shutdown()
            server.server_close()
        command(['ip', 'addr', 'del', METADATA + '/32', 'dev', 'lo'])
