"""Original Unlicense one-shot fresh private VM installer, owned by systemd.

Never retry this process against retained state. The controller observes its
same unit after timeout; initialization is not an idempotent resume operation.
"""
import sys
if __name__ == '__main__' and not sys.flags.isolated:
    raise SystemExit('Isolated Python required')
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import time
import types
import urllib.request

ROOT = Path('/var/lib/azd-santa-qualification')
COMPOSE_VERSION = '2.40.3+ds1-0ubuntu1~24.04.1'
DOCKER_VERSION = '29.1.3-0ubuntu3~24.04.2'
COMPOSE_SHA = 'd87a11e944c990dc9f2186115b1136c1cbffffc870845caff0cbdcce0780f41d'
COMPOSE_PLUGIN = Path('/usr/libexec/docker/cli-plugins/docker-compose')
SYSCTL_CONFIG = Path('/etc/sysctl.d/90-azd-santa-qualification.conf')
OVERRIDING_PLUGINS = ('/usr/local/lib/docker/cli-plugins/docker-compose',
    '/usr/local/libexec/docker/cli-plugins/docker-compose', '/usr/lib/docker/cli-plugins/docker-compose',
    '/root/.docker/cli-plugins/docker-compose')


def require(value):
    if not value: raise ValueError('Private installer boundary failed')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs): return None


def validate_target(target):
    require(set(target) == {'TenantId', 'SubscriptionId', 'EnvironmentName', 'ResourceGroup', 'VmName', 'VmId', 'VmInstanceId'})
    guid = r'[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}'
    require(all(re.fullmatch(guid, target[k]) for k in ('TenantId', 'SubscriptionId', 'VmInstanceId')))
    require(re.fullmatch('[a-z0-9-]{2,32}', target['EnvironmentName']) and
            target['ResourceGroup'] == 'rg-azd-santa-vm-' + target['EnvironmentName'] and target['VmName'] == 'vm-santa-lab')
    require(target['VmId'] == '/subscriptions/' + target['SubscriptionId'] + '/resourceGroups/' + target['ResourceGroup'] + '/providers/Microsoft.Compute/virtualMachines/vm-santa-lab')


def attest_guest(context):
    validate_target(context['target'])
    # Exact immutable guest identity before any package or runtime mutation.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    request = urllib.request.Request('http://169.254.169.254/metadata/instance/compute?api-version=2021-02-01', headers={'Metadata': 'true'})
    with opener.open(request, timeout=3) as response: raw = response.read(65537)
    require(len(raw) <= 65536); metadata = json.loads(raw)
    require(metadata['subscriptionId'].lower() == context['target']['SubscriptionId'] and
            metadata['resourceId'].lower() == context['target']['VmId'].lower() and metadata['vmId'].lower() == context['target']['VmInstanceId'])
    tags = {item['name']: item['value'] for item in metadata['tagsList']}
    require(tags.get('azd-solution') == 'azd-santa' and tags.get('purpose') == 'synthetic-vm-lab' and tags.get('azd-env-name') == context['target']['EnvironmentName'])
    return selected_origin(context, metadata)


def selected_origin(context, metadata):
    """Optional fresh-only public hostname, never an arbitrary caller URL."""
    if 'https_origin' not in context:
        return 'https://localhost:8000'
    origin = context['https_origin']
    target = context['target']
    validate_target(target)
    region = metadata.get('location')
    require(type(region) is str and re.fullmatch(r'[a-z0-9]{2,32}', region))
    label = 'santa-' + target['SubscriptionId'].replace('-', '')[:16] + '-' + target['EnvironmentName'] + '-vm'
    require(type(origin) is str and origin == 'https://' + label + '.' + region + '.cloudapp.azure.com')
    return origin


def selected_https_stage(context, bundle, origin):
    if origin == 'https://localhost:8000':
        require('https_endpoint' not in context)
        return None
    endpoint = context['https_endpoint']
    target = context['target']
    for key in ('TenantId', 'SubscriptionId', 'EnvironmentName', 'VmId', 'VmInstanceId'):
        require(endpoint[key] == target[key])
    require(origin == 'https://' + endpoint['Fqdn'])
    candidate = load(bundle, 'prepare_https_proxy')
    candidate.validate_facts(endpoint)
    load(bundle, 'https_edge')
    return load(bundle, 'prepare_held_https')


def write(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as output:
        json.dump(value, output, sort_keys=True); output.flush(); os.fsync(output.fileno())


def verified(context_path, digest):
    path = Path(context_path)
    require(path.is_absolute() and path == path.resolve(strict=True) and path.is_relative_to(ROOT))
    raw = path.read_bytes(); require(hashlib.sha256(raw).hexdigest() == digest)
    context = json.loads(raw); bundle = path.parent
    require(context['scope'] == 'private-azd-install-v1' and bundle.name == context['bundle_sha256'])
    manifest = (bundle / 'bundle.json').read_bytes()
    require(hashlib.sha256(manifest).hexdigest() == context['bundle_sha256'])
    files = json.loads(manifest)['files']
    for name, metadata in files.items():
        require(name in {'zentral-source.lock.json', 'dependency-images.lock.json', 'caddy.lock.json'}
                or re.fullmatch(r'[a-zA-Z0-9_-]+\.(?:py|sh|json)', name))
        selected = bundle / name; info = selected.lstat()
        require(selected == selected.resolve(strict=True) and info.st_uid == 0 and not info.st_mode & 0o022)
        require(hashlib.sha256(selected.read_bytes()).hexdigest() == metadata['sha256'])
    return context, bundle


def load(bundle, name):
    path = bundle / (name + '.py')
    module = types.ModuleType(name); module.__file__ = str(path); sys.modules[name] = module
    exec(compile(path.read_bytes(), str(path), 'exec'), module.__dict__)
    return module


def reject_plugin_overrides():
    # Must precede bootstrap: its diagnostics execute `docker compose version`.
    for value in OVERRIDING_PLUGINS:
        path = Path(value)
        require(not path.exists() and not path.is_symlink())
    if COMPOSE_PLUGIN.exists() or COMPOSE_PLUGIN.is_symlink():
        require(COMPOSE_PLUGIN == COMPOSE_PLUGIN.resolve(strict=True) and COMPOSE_PLUGIN.is_file()
                and hashlib.sha256(COMPOSE_PLUGIN.read_bytes()).hexdigest() == COMPOSE_SHA)


def load_stage(bundle):
    # Isolated Python does not search the uploaded bundle directory. Register
    # each verified dependency before stage() imports its worker hash contract.
    for name in ('prepare_zentral_eval', 'prepare_database_roles', 'runtime_service', 'entra_runtime'):
        load(bundle, name)
    return load(bundle, 'stage_runtime')


def activate_runtime(bundle, compose, work):
    load(bundle, 'test_live_zentral')
    runtime = load(bundle, 'runtime_service')
    policies = {name: hashlib.sha256((bundle / file).read_bytes().replace(b'\r\n', b'\n')).hexdigest()
                for name, file in {'policy': 'operator_mfa.py', 'recovery': 'operator_recovery.py',
                                   'sealed': 'sealed_setup.py', 'admission': 'santa_admission.py'}.items()}
    manifest = runtime.prepare(compose, work / 'runtime-service', policies)
    digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    supervisor = runtime.Runtime(manifest, digest)
    supervisor.bind_admission_fresh()
    if './entra.env' in supervisor.data['services']['web'].get('env_file', []):
        entra = load(bundle, 'entra_runtime')
        script = runtime.checked_path(bundle / 'entra_runtime.py')
        entra.install(runtime, script, manifest, digest)
    else:
        runtime.install_unit(manifest, digest, enable_now=True)


class InstallFailure(ValueError):
    def __init__(self, exit_status):
        super().__init__('Private installer phase failed')
        self.exit_status = exit_status


def open_entra(context, bundle, origin):
    import base64
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    setup = load(bundle, 'sealed_setup')
    envelope = context['entra_envelope']
    kid = envelope['kid_sha256']
    require(re.fullmatch('[a-f0-9]{64}', kid) and origin == context['https_origin'])
    path = Path('/run') / ('azd-santa-' + kid + '.key')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as stream:
        info = os.fstat(stream.fileno())
        require(info.st_uid == 0 and not info.st_mode & 0o077)
        path.unlink()
        key = serialization.load_der_private_key(stream.read(), password=None)
    public = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    digest = context['bundle_sha256']
    target = setup.target_digest(context['target']['VmInstanceId'], origin)
    require(hashlib.sha256(public).hexdigest() == kid and envelope['scope'] == setup.SCOPE
            and envelope['version'] == 1 and envelope['algorithm'] == setup.ALGORITHM
            and envelope['mode'] == 'install-entra' and envelope['context_sha256'] == digest
            and envelope['target_sha256'] == target)
    def decode(field):
        return base64.b64decode(envelope[field + '_base64'], validate=True)
    secret = key.decrypt(decode('wrapped_key'), padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    settings = json.loads(AESGCM(secret).decrypt(decode('nonce'), decode('ciphertext'),
                                                setup.aad('install-entra', kid, digest, target)))
    require(type(settings) is dict and settings)
    return settings


def stage_backend(bundle, source, work, image, context, entra, run):
    stage = load_stage(bundle)
    options = {'entra_settings': entra} if entra is not None else {}
    receipt = stage.stage(source, bundle / 'dependency-images.lock.json', work, image,
                          https_origin=context.get('https_origin'), **options)
    compose = work / 'compose.json'; data = json.loads(compose.read_text())
    require(('./entra.env' in data['services']['web'].get('env_file', [])) == (entra is not None))
    if entra is not None:
        # Staging owns both operations using credential-free management jobs.
        require(receipt['scope'] == 'fresh-private-entra-staging'
                and receipt['security_store_initialization'] == 'fresh-complete'
                and receipt['app_containers'] == 'created-stopped')
    else:
        command = ['docker', '--host', 'unix:///var/run/docker.sock', 'compose', '--project-name', data['name'], '-f', str(compose)]
        # Explicit fresh admission only after the fresh owner/runtime job passed.
        run('fresh-security-store', command + ['run', '--rm', '--no-deps', '--pull', 'never', '--entrypoint', 'python',
            'web', 'server/manage.py', 'operator_security_store', 'fresh'])
        # The supervisor admits existing initialized containers; create the
        # three stopped application containers without starting their listener.
        run('create-app-containers', command + ['create', '--no-build', '--no-recreate', '--pull', 'never', 'web', 'workers', 'celery'])
    return compose


def install(context_path, digest):
    phase = 40
    try:
        require(os.geteuid() == 0 and platform.machine() == 'x86_64')
        os.umask(0o077)
        context, bundle = verified(context_path, digest)
        phase = 41
        origin = attest_guest(context)
        https_stage = selected_https_stage(context, bundle, origin)
        entra = open_entra(context, bundle, origin) if 'entra_envelope' in context else None
        phase = 42
        work = ROOT / ('private-runtime-' + context['target']['EnvironmentName'])
        require(not work.exists() and not Path('/etc/systemd/system/azd-santa-runtime.service').exists())
    except Exception:
        raise InstallFailure(phase) from None
    phase = 43
    try:
        evidence = bundle / 'install-evidence'; evidence.mkdir(mode=0o700)
        sequence = 0
        environment = {k: v for k, v in os.environ.items() if not k.startswith(('DOCKER_', 'COMPOSE_'))}
        environment['DOCKER_BUILDKIT'] = '0'  # Actual qualified builder lane.
        environment['SANTA_COMPOSE_PACKAGE_VERSION'] = COMPOSE_VERSION
        environment['SANTA_DOCKER_PACKAGE_VERSION'] = DOCKER_VERSION
        docker_config = evidence / 'docker-config'; docker_config.mkdir(mode=0o700)
        environment['DOCKER_CONFIG'] = str(docker_config)  # No inherited extra plugin dirs.
    except Exception:
        raise InstallFailure(phase) from None
    timeout_details = {}
    def run(label, args, timeout=120, cwd=None):
        nonlocal sequence
        sequence += 1
        receipt = evidence / f'{sequence:03d}-{label}.json'
        started = time.monotonic()
        try:
            result = subprocess.run(args, capture_output=True, text=True, timeout=timeout, env=environment, cwd=cwd)
        except subprocess.TimeoutExpired:
            # Partial output and exception text can contain private values.
            timeout_details.update(timed_out=True, label=label, timeout_seconds=timeout,
                                   elapsed_seconds=time.monotonic() - started)
            write(receipt, dict(step=sequence, **timeout_details))
            raise
        write(receipt, dict(returncode=result.returncode, stdout=result.stdout, stderr=result.stderr))
        require(result.returncode == 0)
        return result.stdout
    try:
        reject_plugin_overrides()
        run('docker-prerequisites', ['/bin/bash', str(bundle / 'bootstrap-host.sh')], 1000)
        plugin = COMPOSE_PLUGIN
        require(hashlib.sha256(plugin.read_bytes()).hexdigest() == COMPOSE_SHA)
        # Local/root plugins override the distro binary: reject hidden suppliers.
        reject_plugin_overrides()
        require(run('compose-package', ['dpkg-query', '-W', '-f=${Version}', 'docker-compose-v2']).strip() == COMPOSE_VERSION)
        require(run('docker-package', ['dpkg-query', '-W', '-f=${Version}', 'docker.io']).strip() == DOCKER_VERSION)
        plugins = json.loads(run('plugin-supplier', ['docker', 'info', '--format', '{{json .ClientInfo.Plugins}}']))
        selected = [entry for entry in plugins if entry['Name'] == 'compose']
        require(len(selected) == 1 and selected[0]['Path'] == str(plugin))
        run('compose-capability', ['docker', 'compose', 'run', '--help'])
        kernel_value = 'vm.max_map_count=1048576'
        persisted = SYSCTL_CONFIG.exists()
        if persisted:
            require(SYSCTL_CONFIG.read_text() == kernel_value + '\n')
        run('kernel', ['sysctl', '-w', kernel_value])
        if not persisted:
            SYSCTL_CONFIG.write_text(kernel_value + '\n')
        if https_stage is not None:
            phase = 46
            stage_receipt = https_stage.stage_on_guest(context['https_endpoint'], run)
            write(evidence / 'held-https.json', stage_receipt)
        phase = 44
        source_module = load(bundle, 'prepare_source')
        source = Path(source_module.prepare(bundle / 'upstream')['source'])
        compiler = load(bundle, 'prepare_core_build')
        compiler.derive_core_dockerfile(source, source / 'Dockerfile.core')
        tag = 'azd-santa-private:' + context['bundle_sha256']
        run('core-build', ['docker', '--host', 'unix:///var/run/docker.sock', 'build', '--file', 'Dockerfile.core',
            '--memory', '2500m', '--memory-swap', '2500m', '--build-arg', 'APP_ENV=core', '--build-arg', 'APP_VERSION=' + source_module.COMMIT,
            '--label', 'org.opencontainers.image.revision=' + source_module.COMMIT, '--label', 'io.azd-santa.variant=core-experiment', '--tag', tag, '.'], 2400, source)
        image = run('built-image-id', ['docker', '--host', 'unix:///var/run/docker.sock', 'image', 'inspect', '--format', '{{.Id}}', tag]).strip()
        require(re.fullmatch('sha256:[a-f0-9]{64}', image))
        locks = json.loads((bundle / 'dependency-images.lock.json').read_text())
        require(set(locks) == {'postgres', 'redis', 'rabbitmq', 'elasticsearch'})
        for name, ref in locks.items():
            require(re.fullmatch('[a-z0-9][a-z0-9./:_-]*@sha256:[a-f0-9]{64}', ref))
            run('pull-' + name, ['docker', '--host', 'unix:///var/run/docker.sock', 'pull', ref], 360)
        phase = 45
        compose = stage_backend(bundle, source, work, image, context, entra, run)
        activate_runtime(bundle, compose, work)
        run('runtime-active', ['systemctl', 'is-active', 'azd-santa-runtime.service'])
        facts = {**context['target'], 'ImageId': image, 'ComposePath': str(compose),
                 'ComposeSha256': hashlib.sha256(compose.read_bytes()).hexdigest(), 'Origin': origin}
        write(bundle / 'complete.json', dict(scope='private-azd-install-complete', bundle_sha256=context['bundle_sha256'],
              outputs=facts, limitation='Unit ready; client finalizer must verify initialized runtime before operator binding'))
    except Exception:
        write(bundle / 'failed.json', dict(scope='private-azd-install-failed', step=sequence,
              action='Inspect retained private evidence and same unit; initialization is never replayed',
              **timeout_details))
        raise InstallFailure(phase) from None


if __name__ == '__main__':
    parser = argparse.ArgumentParser(); parser.add_argument('--context', required=True); parser.add_argument('--sha256', required=True)
    arguments = parser.parse_args()
    try: install(arguments.context, arguments.sha256)
    except InstallFailure as error:
        # systemd retains this process exit status even when preflight could not
        # write evidence safely. The observer decodes only known status values.
        raise SystemExit(error.exit_status) from None
    except BaseException: raise SystemExit('Private install failed; retained job/data require inspection. Never retry initialization.') from None
