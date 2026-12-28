"""Offline dependency/provenance and failed-startup receipt checks."""
import json
import contextlib
import io
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'experiments/server'))
import lock_dependencies as dependencies
import entra_runtime
import stage_runtime as runtime
import test_zentral_eval as generated


class Staging(unittest.TestCase):
    def setUp(self):
        self.generated = generated.ZentralEvaluation()
        self.generated.setUp()
        self.addCleanup(self.generated.doCleanups)
        self.destination = self.generated.root.resolve() / 'role-stage'
        self.lock = self.generated.root / 'lock.json'
        self.lock.write_text(json.dumps(self.generated.lock))
        self.image = 'sha256:' + 'a' * 64
        self.calls = []
        self.failure = None
        self.search_attempts = 0

    def run_stage(self, **options):
        def prepare(*args, **kwargs):
            with patch.dict(generated.generator.SOURCE_HASHES, self.generated.hashes, clear=True):
                generated.generator.prepare(*args, **kwargs)
        with patch.object(runtime, 'require_host'), \
                patch.object(runtime, 'private_directory'), \
                patch.object(runtime, 'private_file', side_effect=lambda path: Path(path)), \
                patch.object(runtime, 'initialize_snapshot_volume') as snapshot_volume, \
                patch.object(runtime, 'prepare', side_effect=prepare), \
                patch.object(runtime.os, 'chown', create=True) as chown, \
                patch.object(runtime.subprocess, 'run', side_effect=self.docker):
            self.chown = chown
            return runtime.stage(self.generated.source, self.lock, self.destination, self.image, **options)

    def test_native_repository_ownership_only_touches_fresh_verified_empty_volume(self):
        from types import SimpleNamespace
        import stat
        root=self.generated.root.resolve()/'docker';data=root/'volumes/project_elasticsearch_snapshots/_data';data.mkdir(parents=True)
        configured={'services':{'elastic':{'image':'elastic@sha256:'+'f'*64}}}
        owner=[0];user=['1000:0']
        def run(label,args):
            if label=='snapshot-image':value=json.dumps([{'Config':{'User':user[0]}}])
            elif label=='snapshot-docker-root':value=str(root)
            else:value=json.dumps([dict(Name='project_elasticsearch_snapshots',Driver='local',Options={},Labels={'com.docker.compose.project':'project'},Mountpoint=str(data))])
            return SimpleNamespace(stdout=value)
        def chown(path,uid,gid):self.assertEqual(path,data);self.assertEqual((uid,gid),(1000,0));owner[0]=uid
        with patch.object(runtime.os,'chown',side_effect=chown,create=True) as mutate, \
             patch.object(Path,'stat',side_effect=lambda *a,**kw:SimpleNamespace(st_uid=owner[0],st_gid=0,st_mode=stat.S_IFDIR|0o700)):
            runtime.initialize_snapshot_volume('project',configured,run);mutate.assert_called_once()
            owner[0]=0;(data/'retained').write_text('never overwrite')
            mutate.reset_mock()
            with self.assertRaises(ValueError):runtime.initialize_snapshot_volume('project',configured,run)
            mutate.assert_not_called();self.assertEqual((data/'retained').read_text(),'never overwrite')
            user[0]='0:0'
            with self.assertRaises(ValueError):runtime.initialize_snapshot_volume('project',configured,run)
            mutate.assert_not_called()

    def docker(self, args, **kwargs):
        self.calls.append(args)
        self.assertEqual(args[:3], runtime.DOCKER)
        self.assertFalse(any(key.startswith(('COMPOSE_', 'DOCKER_')) for key in kwargs['env'] if key != 'DOCKER_CONFIG'))
        output, status = '', 0
        if 'compose' in args and 'run' in args and args[-1] != '--help' and (self.destination / 'entra.env').exists():
            job = json.loads(Path(args[args.index('-f') + 1]).read_text())['services']['web']
            self.assertEqual(job['env_file'], ['./runtime.env'])
            self.assertNotIn('group_add', job)
            self.assertEqual(job['volumes'], ['./conf/base.json:/zentral-eval-conf/base.json:ro',
                                              'media_data:/var/zentral'])
        if args[3:5] == ['image', 'inspect']:
            labels = {'org.opencontainers.image.revision': runtime.COMMIT, 'io.azd-santa.variant': 'core-experiment'}
            output = json.dumps([{'Id': self.image, 'Config': {'Labels': {} if self.failure == 'image-label' else labels}}])
        elif self.failure == 'entra-import' and 'jwt.PyJWK.from_dict' in args[-1]:
            status = 1
        elif args[-1] == '--help':
            output = '--env' if self.failure == 'compose-capability' else '--env-from-file'
        elif args[3] == 'ps' and self.failure == 'namespace':
            output = 'f' * 64
        elif args[3:5] == ['volume', 'ls'] and self.failure == 'volume':
            output = json.loads((self.destination / 'compose.json').read_text())['name'] + '_postgres_data'
        elif args[-1] == 'PING':
            output = 'PONG'
        elif '/_cluster/health' in args[-1]:
            self.search_attempts += 1
            if self.failure == 'search-never' or (self.failure == 'search-delayed' and self.search_attempts < 3):
                status = 1
        elif '--env-from-file' in args:
            if self.failure and self.failure.startswith('timeout'):
                raise subprocess.TimeoutExpired(args, 600, stderr=b'private-owner-timeout synthetic-entra-secret')
            if self.failure == 'initialize':
                status = 1
            elif self.failure != 'missing-completion':
                (self.destination / 'database-initialization/attempt.json').write_text('{"state":"outcome-requires-inspection"}')
                (self.destination / 'database-initialization/attempt.json.complete').write_text(json.dumps(
                    {'scope': 'fresh-database-initialization', 'state': 'runtime-role-checked'}))
        elif args[3] == 'inspect':
            if self.failure and self.failure.startswith('timeout'):
                name = args[-1]
                project = json.loads((self.destination / 'compose.json').read_text())['name']
                self.assertEqual(args[4], '--format')
                self.assertNotIn('.Config.Env', args[5])
                output = json.dumps({'Id': 'c' * 64, 'Name': '/' + name,
                                      'Image': 'sha256:' + 'b' * 64 if self.failure == 'timeout-wrong-owner' else self.image,
                                      'Config': {'Labels': {'com.docker.compose.project': project,
                                                            'com.docker.compose.service': 'web',
                                                            'com.docker.compose.oneoff': 'True'}}})
            else:
                status = 1
        elif self.failure == 'django-check' and args[-2:] == ['server/manage.py', 'check']:
            status = 1
        elif self.failure == 'store-import' and 'importlib.import_module' in args[-1]:
            status = 1
        return subprocess.CompletedProcess(args, status, output, 'private-diagnostic-canary' if status else '')
    def test_existing_lock_does_not_contact_docker(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(dependencies.subprocess, 'run') as run:
            path = Path(directory) / 'lock.json'
            path.write_text('keep')
            with self.assertRaises(FileExistsError):
                dependencies.acquire(path)
            run.assert_not_called()
            self.assertEqual(path.read_text(), 'keep')

    def test_acquisition_records_real_inspected_digest_not_tag(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(dependencies.subprocess, 'run'), patch.object(dependencies.subprocess, 'check_output', return_value=json.dumps([{'RepoDigests': ['example.invalid/image@sha256:' + 'a' * 64]}])):
            path = Path(directory) / 'lock.json'
            dependencies.acquire(path)
            lock = json.loads(path.read_text())
            self.assertEqual(set(lock), set(dependencies.IMAGES))
            self.assertTrue(all('@sha256:' in value for value in lock.values()))

    def test_floating_inspection_is_not_written_as_lock(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(dependencies.subprocess, 'run'), patch.object(dependencies.subprocess, 'check_output', return_value=json.dumps([{'RepoDigests': ['redis:latest']}])):
            path = Path(directory) / 'lock.json'
            with self.assertRaises(ValueError):
                dependencies.acquire(path)
            self.assertFalse(path.exists())

    def test_wrong_image_label_never_starts_containers(self):
        self.failure = 'image-label'
        with self.assertRaises(ValueError): self.run_stage()
        self.assertEqual(len(self.calls), 1)
        self.assertFalse(self.destination.exists())

    def test_real_check_failure_is_not_reported_as_success(self):
        self.failure = 'django-check'
        with self.assertRaisesRegex(RuntimeError, 'django-check'): self.run_stage()
        self.assertFalse((self.destination / 'stage-receipt.json').exists())
        self.assertIn('private-diagnostic-canary', next(self.destination.glob('*-django-check.json')).read_text())

    def test_django_success_cannot_hide_a_missing_required_store_import(self):
        self.failure = 'store-import'
        with self.assertRaisesRegex(RuntimeError, 'store-import-check'): self.run_stage()
        self.assertFalse((self.destination / 'stage-receipt.json').exists())

    def test_fresh_role_job_is_single_root_job_and_normal_checks_have_no_owner_environment(self):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            result = self.run_stage()
        self.assertFalse(result['listener_started'])
        self.assertFalse(any('oauthlib' in args[-1] for args in self.calls))
        owners = [args for args in self.calls if '--env-from-file' in args]
        self.assertEqual(len(owners), 1)
        owner = owners[0]
        self.assertEqual(owner[owner.index('--user') + 1], '0')
        self.assertIn(str(self.destination / 'runtime.env') + ':/run/azd-runtime.env:ro', owner)
        self.assertIn('initialize', owner)
        self.assertTrue((self.destination / 'database-initialization/binding.json').exists())
        self.assertTrue((self.destination / 'stage-receipt.json').exists())
        self.assertTrue(any('zentral_owner' in args for args in self.calls if 'pg_isready' in args))
        self.assertFalse(any(args[-1] in ('workers', 'celery', 'web') for args in self.calls if 'up' in args))
        secret = dict(line.split('=', 1) for line in (self.destination / 'migration.env').read_text().splitlines())['POSTGRES_PASSWORD']
        self.assertNotIn(secret, repr(self.calls) + output.getvalue())

    def test_initializer_failure_preserves_unknown_state_and_never_retries(self):
        self.failure = 'initialize'
        with self.assertRaisesRegex(RuntimeError, 'initialize'): self.run_stage()
        self.assertTrue((self.destination / 'database-initialization/binding.json').exists())
        self.assertFalse((self.destination / 'stage-receipt.json').exists())
        count = len(self.calls)
        with self.assertRaises(FileExistsError): self.run_stage()
        self.assertEqual(len(self.calls), count)
        self.assertEqual(sum('--env-from-file' in args for args in self.calls), 1)

    def test_search_connection_refusal_waits_before_requesting_initialization(self):
        self.failure = 'search-delayed'
        with patch.object(runtime.time, 'sleep'), contextlib.redirect_stdout(io.StringIO()):
            self.run_stage()
        self.assertEqual(self.search_attempts, 3)
        search_calls = [index for index, args in enumerate(self.calls) if '/_cluster/health' in args[-1]]
        owner_call = next(index for index, args in enumerate(self.calls) if '--env-from-file' in args)
        self.assertGreater(owner_call, search_calls[-1])

    def test_search_readiness_deadline_never_requests_owner_initialization(self):
        self.failure = 'search-never'
        def clock():
            return 121 if self.search_attempts else 0
        with patch.object(runtime.time, 'monotonic', side_effect=clock), patch.object(runtime.time, 'sleep'):
            with self.assertRaisesRegex(TimeoutError, 'search'):
                self.run_stage()
        self.assertFalse((self.destination / 'database-initialization').exists())
        self.assertFalse(any('--env-from-file' in args for args in self.calls))

    def test_initializer_timeout_stops_only_its_verified_concrete_id(self):
        self.failure = 'timeout'
        with self.assertRaisesRegex(RuntimeError, 'timed out'): self.run_stage()
        stops = [args for args in self.calls if args[3] == 'stop']
        self.assertEqual(stops, [runtime.DOCKER + ['stop', '--time', '5', 'c' * 64]])
        self.assertFalse((self.destination / 'stage-receipt.json').exists())

    def entra_input(self):
        path = self.generated.root / 'source-entra.env'
        path.write_text(
            'AZD_SANTA_ENTRA_TENANT_ID=11111111-1111-4111-8111-111111111111\n'
            'AZD_SANTA_ENTRA_CLIENT_ID=22222222-2222-4222-8222-222222222222\n'
            'AZD_SANTA_ENTRA_OPERATOR_OBJECT_ID=33333333-3333-4333-8333-333333333333\n'
            'AZD_SANTA_ENTRA_CLIENT_SECRET=synthetic-entra-secret\n')
        return path

    @unittest.skipUnless(sys.platform == 'linux', 'POSIX staging')
    def test_managed_identity_replaces_the_password_in_the_bound_slot(self):
        from seal_install_entra import read_settings
        source = self.entra_input()
        group = 'AZD_SANTA_ENTRA_ADMIN_GROUP_ID=44444444-4444-4444-8444-444444444444'
        source.write_text(source.read_text() + group + '\n')
        selector = ('/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/'
                    'rg-azd-santa-vm-test/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-santa-operator')
        source.write_text(source.read_text().replace('CLIENT_SECRET=synthetic-entra-secret',
                                                     'MANAGED_IDENTITY_ID=' + selector))
        source.chmod(0o600)
        self.assertIn('AZD_SANTA_ENTRA_MANAGED_IDENTITY_ID', read_settings(source.resolve()))
        info = SimpleNamespace(st_uid=0, st_gid=1999, st_mode=0o100440)
        origin = 'https://santa-0123456789abcdef-test-vm.eastus.cloudapp.azure.com'
        with patch.object(entra_runtime.os, 'fstat', return_value=info):
            self.run_stage(https_origin=origin, entra_env=source)
        self.assertIn(group, (self.destination / 'entra.env').read_text().splitlines())
        self.assertEqual((self.destination / 'conf/entra-secret').read_text(), selector)
        source.write_text(source.read_text().replace('id-santa-operator', 'unrelated'))
        with self.assertRaises(ValueError):
            read_settings(source.resolve())

    @unittest.skipUnless(sys.platform == 'linux', 'Entra staging requires POSIX mode and group semantics')
    def test_missing_entra_import_stops_before_dependency_creation(self):
        self.failure = 'entra-import'
        info = SimpleNamespace(st_uid=0, st_gid=1999, st_mode=0o100440)
        origin = 'https://santa-0123456789abcdef-test-vm.eastus.cloudapp.azure.com'
        with patch.object(entra_runtime.os, 'fstat', return_value=info):
            with self.assertRaisesRegex(RuntimeError, 'image-body'):
                self.run_stage(https_origin=origin, entra_env=self.entra_input())
        probe = self.calls[-1]
        self.assertEqual(probe[probe.index('--network') + 1], 'none')
        for symbol in ('requests', 'WebApplicationClient', 'OAuth2Error', 'RS256'):
            self.assertIn(symbol, probe[-1])
        self.assertFalse(any('create' in args or 'up' in args for args in self.calls))
        self.assertFalse((self.destination / 'stage-receipt.json').exists())

    @unittest.skipUnless(sys.platform == 'linux', 'Entra staging tests require POSIX mode and group semantics')
    def test_entra_fresh_staging_creates_stopped_apps_after_credential_free_jobs(self):
        info = SimpleNamespace(st_uid=0, st_gid=1999, st_mode=0o100440)
        origin = 'https://santa-0123456789abcdef-test-vm.eastus.cloudapp.azure.com'
        with patch.object(entra_runtime.os, 'fstat', return_value=info):
            receipt = self.run_stage(https_origin=origin, entra_env=self.entra_input())
        self.assertFalse(receipt['listener_started'])
        self.assertEqual(receipt['scope'], 'fresh-private-entra-staging')
        self.assertEqual(receipt['security_store_initialization'], 'fresh-complete')
        self.assertEqual(receipt['app_containers'], 'created-stopped')
        self.assertIn(['operator_security_store', 'fresh'], [args[-2:] for args in self.calls])
        self.assertEqual(self.calls[-1][-8:], ['create', '--no-build', '--no-recreate', '--pull', 'never',
                                              'web', 'workers', 'celery'])
        self.assertEqual(Path(self.calls[-1][self.calls[-1].index('-f') + 1]), self.destination / 'compose.json')

    @unittest.skipUnless(sys.platform == 'linux', 'Entra staging tests require POSIX mode and group semantics')
    def test_entra_secret_is_local_to_web_config_and_absent_from_failure_evidence(self):
        path = self.entra_input()
        self.failure = 'timeout'
        origin = 'https://santa-0123456789abcdef-test-vm.eastus.cloudapp.azure.com'
        info = SimpleNamespace(st_uid=0, st_gid=1999, st_mode=0o100440)
        with patch.object(entra_runtime.os, 'fstat', return_value=info):
            with self.assertRaisesRegex(RuntimeError, 'timed out'):
                self.run_stage(https_origin=origin, entra_env=path)
        services = json.loads((self.destination / 'compose.json').read_text())['services']
        self.assertEqual([name for name, service in services.items()
                          if './entra.env' in service.get('env_file', [])], ['web'])
        self.assertEqual((self.destination / 'entra.env').stat().st_mode & 0o777, 0o600)
        self.assertNotIn('synthetic-entra-secret', (self.destination / 'entra.env').read_text())
        credential = self.destination / 'conf/entra-secret'
        self.assertEqual(credential.read_text(), 'synthetic-entra-secret')
        self.assertEqual(credential.stat().st_mode & 0o777, 0o440)
        self.chown.assert_called_once_with(credential, 0, 1999)
        self.assertEqual({name: row['group_add'] for name, row in services.items() if 'group_add' in row},
                         {'web': ['1999']})
        for diagnostic in self.destination.glob('*.json'):
            self.assertNotIn('synthetic-entra-secret', diagnostic.read_text())
        timeout = next(self.destination.glob('*-initialize.json'))
        self.assertIn('<redacted>', timeout.read_text())

    def test_zero_exit_without_completion_does_not_admit_runtime(self):
        self.failure = 'missing-completion'
        with self.assertRaises(FileNotFoundError): self.run_stage()
        self.assertFalse(any(args[-2:] == ['operator_database', 'check'] for args in self.calls))

    def test_namespace_collision_prevents_new_container_or_service_creation(self):
        self.failure = 'volume'
        with self.assertRaisesRegex(ValueError, 'namespace already exists'): self.run_stage()
        self.assertFalse(any('run' in args or 'up' in args for args in self.calls))

    def test_missing_owner_job_capability_fails_before_dependency_start(self):
        self.failure = 'compose-capability'
        with self.assertRaisesRegex(ValueError, 'env-from-file'): self.run_stage()
        self.assertFalse(any('up' in args or '--env-from-file' in args for args in self.calls))

    def test_timeout_cleanup_rejects_an_unselected_helper_without_stopping_it(self):
        self.failure = 'timeout-wrong-owner'
        with self.assertRaisesRegex(RuntimeError, 'ownership/outcome'): self.run_stage()
        self.assertFalse(any(args[3] == 'stop' for args in self.calls))

    def test_unprivileged_host_is_rejected_before_docker(self):
        with patch.object(runtime.sys, 'platform', 'linux'), patch.object(runtime.os, 'geteuid', return_value=1000, create=True):
            with self.assertRaisesRegex(ValueError, 'privileged Linux'): runtime.require_host()


if __name__ == '__main__':
    unittest.main()
