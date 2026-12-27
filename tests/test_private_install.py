"""Offline bounded relay/job guards. No package, Docker, systemd or Azure calls."""
import base64
from contextlib import nullcontext
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('install_transport', ROOT / 'experiments/server/private_install_transport.py')
relay = importlib.util.module_from_spec(spec); spec.loader.exec_module(relay)
spec = importlib.util.spec_from_file_location('private_install', ROOT / 'experiments/server/private_install.py')
installer = importlib.util.module_from_spec(spec); spec.loader.exec_module(installer)


def package():
    files = {}
    for name in relay.FILES:
        body = Path(installer.__file__).read_bytes() if name == 'private_install.py' else b'# original synthetic source\n'
        files[name] = dict(sha256=hashlib.sha256(body).hexdigest(), base64=base64.b64encode(body).decode())
    raw = json.dumps(dict(scope='private-azd-source-v1', files=files), sort_keys=True).encode()
    zipped = gzip.compress(raw)
    return hashlib.sha256(raw).hexdigest(), hashlib.sha256(zipped).hexdigest(), base64.b64encode(zipped).decode()


class Relay(unittest.TestCase):
    def completed(self, root, digest):
        directory = root / 'installers' / digest; directory.mkdir(parents=True)
        active = dict(scope='private-azd-install-v1', bundle_sha256=digest, target={'EnvironmentName': 'synthetic'})
        context = json.dumps(active).encode()
        (root / 'private-azd-install.json').write_bytes(context)
        (directory / 'context.json').write_bytes(context)
        complete = dict(scope='private-azd-install-complete', bundle_sha256=digest,
                        outputs={'EnvironmentName': 'synthetic'}, limitation='synthetic')
        raw = json.dumps(complete).encode(); (directory / 'complete.json').write_bytes(raw)
        proof = dict(scope='private-azd-install-terminal-success', context_sha256=hashlib.sha256(context).hexdigest(),
                     bundle_sha256=digest, completion_sha256=hashlib.sha256(raw).hexdigest(), invocation='c' * 32,
                     service_result='success', exit_code='exited', exit_status='0')
        (directory / 'terminal-success.json').write_text(json.dumps(proof))
        return directory

    def harness(self, root, external):
        def secure(path):
            self.assertTrue(path.is_relative_to(root)); self.assertFalse(path.is_symlink())
        def exclusive(path, raw, mode=0o600):
            with path.open('xb') as output: output.write(raw)
        return (patch.object(relay, 'ROOT', root), patch.object(relay, 'ACTIVE', root / 'private-azd-install.json'),
            patch.object(relay.os, 'geteuid', return_value=0, create=True), patch.object(relay.os, 'umask'),
            patch.object(relay, 'secure', side_effect=secure), patch.object(relay, 'exclusive', side_effect=exclusive),
            patch.object(relay, 'command', side_effect=external))

    def test_bounded_chunks_and_hash_tamper_cannot_launch_job(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); calls = []
            guards = self.harness(root, lambda args: calls.append(args))
            from contextlib import ExitStack
            with ExitStack() as stack:
                for guard in guards: stack.enter_context(guard)
                digest, archive, data = package()
                with self.assertRaises(ValueError):
                    relay.run(dict(mode='chunk', bundle_sha256=digest, archive_sha256=archive, index=0, count=1, data='a' * 24577))
                relay.run(dict(mode='chunk', bundle_sha256=digest, archive_sha256=archive, index=0, count=1, data=data))
                # Same chunk is safe to retransmit, but not replace.
                relay.run(dict(mode='chunk', bundle_sha256=digest, archive_sha256=archive, index=0, count=1, data=data))
                with self.assertRaises(ValueError):
                    relay.run(dict(mode='chunk', bundle_sha256=digest, archive_sha256=archive, index=0, count=1, data='AAAA'))
                relay.run(dict(mode='chunk', bundle_sha256='f' * 64, archive_sha256=archive, index=0, count=1, data=data))
                with self.assertRaises(ValueError):
                    relay.run(dict(mode='submit', bundle_sha256='f' * 64, archive_sha256=archive, count=1, target={}))
                self.assertFalse((root / 'private-azd-install.json').exists())
                self.assertEqual(calls, [])

    def test_unknown_submission_reserves_once_and_never_restarts_initializer(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); calls = []
            def external(args):
                calls.append(args)
                if args[0] == 'systemd-run': raise subprocess.TimeoutExpired(args, 30)
                if args[:2] == ['systemctl', 'show']: return 'LoadState=not-found\n'
                return ''
            from contextlib import ExitStack
            with ExitStack() as stack:
                for guard in self.harness(root, external): stack.enter_context(guard)
                digest, archive, data = package()
                relay.run(dict(mode='chunk', bundle_sha256=digest, archive_sha256=archive, index=0, count=1, data=data))
                command = dict(mode='submit', bundle_sha256=digest, archive_sha256=archive, count=1, target={'EnvironmentName': 'synthetic'})
                with self.assertRaises(subprocess.TimeoutExpired): relay.run(command)
                self.assertTrue((root / 'private-azd-install.json').exists())
                with self.assertRaises(ValueError): relay.run(command)
                self.assertEqual(sum(args[0] == 'systemd-run' for args in calls), 1)
                launch = next(args for args in calls if args[0] == 'systemd-run')
                self.assertIn('--no-block', launch); self.assertIn('--property=Restart=no', launch)

    def entra_request(self, stack):
        digest, archive, data = package()
        relay.run(dict(mode='chunk', bundle_sha256=digest, archive_sha256=archive, index=0, count=1, data=data))
        sub = '11111111-1111-4111-8111-111111111111'
        target = dict(TenantId='22222222-2222-4222-8222-222222222222', SubscriptionId=sub, EnvironmentName='synthetic',
            ResourceGroup='rg-azd-santa-vm-synthetic', VmName='vm-santa-lab',
            VmId='/subscriptions/' + sub + '/resourceGroups/rg-azd-santa-vm-synthetic/providers/Microsoft.Compute/virtualMachines/vm-santa-lab',
            VmInstanceId='33333333-3333-4333-8333-333333333333')
        metadata = dict(subscriptionId=sub, resourceId=target['VmId'], vmId=target['VmInstanceId'], location='eastus',
            tagsList=[dict(name='azd-solution', value='azd-santa'), dict(name='purpose', value='synthetic-vm-lab'),
                      dict(name='azd-env-name', value='synthetic')])
        opener = stack.enter_context(patch.object(installer.urllib.request, 'build_opener')).return_value
        opener.open.return_value.__enter__.side_effect = lambda: io.BytesIO(json.dumps(metadata).encode())
        stack.enter_context(patch.object(relay, 'Path', side_effect=lambda name: relay.ROOT / Path(name).name))
        return dict(mode='recipient', bundle_sha256=digest, archive_sha256=archive, count=1, target=target,
                    https_origin='https://santa-1111111111114111-synthetic-vm.eastus.cloudapp.azure.com'), metadata

    def test_replacement_and_existing_workloads_block_recipient_before_apt_or_key(self):
        from contextlib import ExitStack
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            for guard in self.harness(Path(directory), lambda _: self.fail('Unexpected job')):
                stack.enter_context(guard)
            request, metadata = self.entra_request(stack)
            request['entra_enabled'] = True
            crypto = stack.enter_context(patch.object(relay, 'ensure_guest_crypto'))
            issue = stack.enter_context(patch.object(relay, 'recipient'))
            with patch.dict(metadata, vmId='replacement'):
                for candidate in (request, dict(request, mode='submit', entra_envelope={}, https_endpoint={})):
                    with self.assertRaises(ValueError):
                        relay.run(candidate)
            (relay.ROOT / 'docker.sock').touch()
            for outputs in (['container'], ['', 'volume']):
                with patch.object(relay, 'command', side_effect=outputs), self.assertRaises(ValueError):
                    relay.run(request)
            crypto.assert_not_called()
            issue.assert_not_called()
            self.assertFalse(relay.ACTIVE.exists())

    def test_guest_dependency_is_only_installed_for_missing_fresh_entra_recipient(self):
        from contextlib import ExitStack
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            for guard in self.harness(Path(directory), lambda _: self.fail('Unexpected job')):
                stack.enter_context(guard)
            issue = stack.enter_context(patch.object(relay, 'recipient'))
            apt = stack.enter_context(patch.object(relay.subprocess, 'run'))
            lookup = stack.enter_context(patch('importlib.util.find_spec', return_value=object()))
            request, metadata = self.entra_request(stack)
            relay.run(dict(request, mode='observe'))
            with self.assertRaises(ValueError):
                relay.run(request)
            lookup.assert_not_called()
            request['entra_enabled'] = True
            self.assertEqual(relay.run(request)['vm_instance_id'], metadata['vmId'])
            apt.assert_not_called()
            issue.assert_called_once()
            lookup.return_value = None
            relay.run(request)
            self.assertEqual(len(apt.call_args_list), 2)
            self.assertIn('update', apt.call_args_list[0].args[0])
            self.assertEqual(apt.call_args.args[0][-1], 'python3-cryptography')
            self.assertTrue(apt.call_args.kwargs['check'])
            issue.reset_mock()
            apt.side_effect = subprocess.TimeoutExpired('apt-get', 300)
            with self.assertRaises(subprocess.TimeoutExpired):
                relay.run(request)
            issue.assert_not_called()
            self.assertFalse(relay.ACTIVE.exists())

    def test_entra_lost_submit_response_observes_only_the_reserved_attempt(self):
        from contextlib import ExitStack
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            calls = []
            def external(args):
                calls.append(args)
                if args[0] == 'systemd-run':
                    raise subprocess.TimeoutExpired(args, 30)
                if args[:2] == ['systemctl', 'show']:
                    return 'LoadState=loaded\nActiveState=activating\nSubState=start\n'
                return ''
            for guard in self.harness(Path(directory), external):
                stack.enter_context(guard)
            request, _ = self.entra_request(stack)
            binding = dict(bundle_sha256=request['bundle_sha256'], target=request['target'], entra_enabled=True,
                           https_origin=request['https_origin'], https_endpoint={'Fqdn': 'selected'})
            submit = dict(binding, mode='submit', archive_sha256=request['archive_sha256'], count=1,
                          entra_envelope={'kid_sha256': 'c' * 64, 'ciphertext_base64': 'opaque'})
            # Interrupted before exclusive reservation can still submit fresh.
            stack.enter_context(patch.object(relay, 'sync_directory'))
            with patch.object(relay.os, 'link', side_effect=OSError('interrupted')):
                with self.assertRaises(OSError):
                    relay.run(submit)
            self.assertEqual(relay.run(dict(binding, mode='observe'))['state'], 'not-installed')
            self.assertFalse(calls and any(row[0] == 'systemd-run' for row in calls))
            # A lost response after reservation must never launch a second job.
            with self.assertRaises(subprocess.TimeoutExpired):
                relay.run(submit)
            observe = dict(binding, mode='observe', recipient_sha256='c' * 64)
            self.assertEqual(relay.run(observe)['state'], 'activating')
            self.assertEqual(relay.run(dict(binding, mode='observe'))['state'], 'activating')
            self.assertEqual(relay.run(submit)['state'], 'activating')
            for change in (dict(recipient_sha256='d' * 64), dict(target={}), dict(https_origin='wrong'),
                           dict(https_endpoint={})):
                with self.assertRaises(ValueError):
                    relay.run({**observe, **change})
            with self.assertRaises(ValueError):
                relay.run(dict(submit, entra_envelope={'kid_sha256': 'd' * 64}))
            with self.assertRaises(ValueError):
                relay.run(dict(binding, mode='recipient'))
            self.assertEqual(sum(args[0] == 'systemd-run' for args in calls), 1)

    def test_relay_requires_explicit_matching_entra_mode_and_https(self):
        from contextlib import ExitStack
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            root = Path(directory)
            for guard in self.harness(root, lambda args: self.fail('Unexpected launch')):
                stack.enter_context(guard)
            digest = 'a' * 64
            submit = dict(mode='submit', bundle_sha256=digest, entra_enabled=True)
            with self.assertRaises(ValueError):
                relay.run(submit)
            with self.assertRaises(ValueError):
                relay.run(dict(submit, entra_envelope={}))
            with self.assertRaises(ValueError):
                relay.run(dict(submit, entra_enabled=False, entra_envelope={}))
            for enabled in (False, True):
                active = dict(bundle_sha256=digest)
                if enabled:
                    active['entra_envelope'] = {'ciphertext_base64': 'opaque'}
                relay.ACTIVE.write_text(json.dumps(active))
                with self.assertRaises(ValueError):
                    relay.run(dict(mode='observe', bundle_sha256=digest, entra_enabled=not enabled))

    def test_existing_different_bundle_or_failed_same_job_is_never_reinitialized(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); digest = 'a' * 64; calls = []
            (root / 'private-azd-install.json').write_text(json.dumps(dict(bundle_sha256=digest, target={})))
            def external(args):
                calls.append(args)
                return 'LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=exit-code\nExecMainStatus=1\nInvocationID=synthetic\n'
            from contextlib import ExitStack
            with ExitStack() as stack:
                for guard in self.harness(root, external): stack.enter_context(guard)
                result = relay.run(dict(mode='observe', bundle_sha256=digest))
                self.assertEqual(result['state'], 'failed')
                with self.assertRaises(ValueError): relay.run(dict(mode='submit', bundle_sha256='b' * 64, target={}))
                self.assertFalse(any(args[0] == 'systemd-run' for args in calls))

    def test_completed_reboot_observes_durable_terminal_proof_without_resubmission(self):
        from contextlib import ExitStack
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder); digest = 'a' * 64; self.completed(root, digest); calls = []
            def external(args):
                calls.append(args)
                return 'LoadState=not-found\n' if args[:2] == ['systemctl', 'show'] else 'active\n'
            with ExitStack() as stack:
                for guard in self.harness(root, external): stack.enter_context(guard)
                value = relay.run(dict(mode='observe', bundle_sha256=digest))
                self.assertEqual(value['state'], 'completed'); self.assertIsNotNone(value['completion'])
                self.assertIn(['systemctl', 'is-active', 'azd-santa-runtime.service'], calls)
                self.assertFalse(any(args[0] == 'systemd-run' for args in calls))

    def test_missing_or_tampered_terminal_proof_never_accepts_completion_after_reboot(self):
        from contextlib import ExitStack
        for missing in (True, False):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as folder:
                root = Path(folder); digest = 'a' * 64; directory = self.completed(root, digest)
                if missing: (directory / 'terminal-success.json').unlink()
                else: (directory / 'complete.json').write_text('{}')
                with ExitStack() as stack:
                    for guard in self.harness(root, lambda args: 'LoadState=not-found\n'): stack.enter_context(guard)
                    with self.assertRaises((ValueError, KeyError)): relay.run(dict(mode='observe', bundle_sha256=digest))

    def test_failed_loaded_unit_overrides_even_valid_terminal_proof_and_completion(self):
        from contextlib import ExitStack
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder); digest = 'a' * 64; self.completed(root, digest)
            def external(args):
                self.assertEqual(args[:2], ['systemctl', 'show'])
                return 'LoadState=loaded\nActiveState=failed\nResult=exit-code\nExecMainStatus=40\nInvocationID=' + 'c' * 32 + '\n'
            context = root / 'installers' / digest / 'context.json'
            for variant in ('intact', 'tampered', 'missing'):
                with self.subTest(variant=variant), ExitStack() as stack:
                    if variant == 'tampered':
                        context.write_text('{}')
                    if variant == 'missing':
                        context.unlink()
                    for guard in self.harness(root, external): stack.enter_context(guard)
                    result = relay.run(dict(mode='observe', bundle_sha256=digest))
                    self.assertEqual(result['state'], 'failed')
                    self.assertIsNone(result['completion'])
                    self.assertEqual(result.get('failure_code'), 'source-verification' if variant == 'intact' else None)

    def test_terminal_recorder_refuses_inferred_success_without_systemd_exit(self):
        with patch.object(relay.os, 'geteuid', return_value=0, create=True), patch.dict(os.environ, {}, clear=True), patch.object(relay, 'exclusive') as write:
            with self.assertRaises(ValueError): relay.record_terminal('/missing', 'a' * 64)
            write.assert_not_called()

    def test_terminal_recorder_binds_actual_exit_to_exclusive_context_and_completion(self):
        from contextlib import ExitStack
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder); manifest = b'original pinned public source manifest'
            digest = hashlib.sha256(manifest).hexdigest(); directory = self.completed(root, digest)
            (directory / 'bundle.json').write_bytes(manifest)
            proof_path = directory / 'terminal-success.json'; proof_path.unlink()
            context = directory / 'context.json'; context_sha = hashlib.sha256(context.read_bytes()).hexdigest()
            with ExitStack() as stack:
                for guard in self.harness(root, lambda args: self.fail('Recorder must not execute external commands')): stack.enter_context(guard)
                stack.enter_context(patch.dict(os.environ, dict(SERVICE_RESULT='success', EXIT_CODE='exited', EXIT_STATUS='0', INVOCATION_ID='c' * 32)))
                relay.record_terminal(str(context), context_sha)
                proof = json.loads(proof_path.read_bytes())
                self.assertEqual(proof['context_sha256'], context_sha)
                self.assertEqual(proof['completion_sha256'], hashlib.sha256((directory / 'complete.json').read_bytes()).hexdigest())
                with self.assertRaises(FileExistsError): relay.record_terminal(str(context), context_sha)


class Installer(unittest.TestCase):
    @unittest.skipUnless(os.name == 'posix', 'POSIX private file contract')
    def test_local_helper_and_guest_roundtrip_tamper_replay_and_file_boundary(self):
        import sys
        from cryptography.exceptions import InvalidTag
        server = ROOT / 'experiments/server'
        digest = 'a' * 64
        origin = 'https://santa-0123456789abcdef-test-vm.eastus.cloudapp.azure.com'
        instance = '1' * 36
        settings = {'AZD_SANTA_ENTRA_' + name: '11111111-1111-4111-8111-111111111111'
                    for name in ('TENANT_ID', 'CLIENT_ID', 'OPERATOR_OBJECT_ID')}
        marker = 'synthetic-secret-' + 'x' * 495
        settings['AZD_SANTA_ENTRA_CLIENT_SECRET'] = marker
        with tempfile.TemporaryDirectory() as folder:
            home = Path(folder).resolve()
            path = home / '.config/azd-santa/test.entra'
            path.parent.mkdir(parents=True)
            path.write_text(''.join(f'{k}={v}\n' for k, v in settings.items()))
            path.chmod(0o600)
            with patch.object(relay, 'Path', return_value=home):
                public = relay.recipient(digest)['public_key']
            args = [sys.executable, '-I', '-B', str(server / 'seal_install_entra.py'),
                    'test', public, digest, instance, origin]
            def invoke():
                result = subprocess.run(args, env={**os.environ, 'HOME': str(home)}, capture_output=True, text=True)
                self.assertNotIn(marker, result.stdout + result.stderr + str(args))
                return result
            result = invoke()
            self.assertEqual(result.returncode, 0, result.stderr)
            envelope = json.loads(result.stdout)
            context = dict(bundle_sha256=digest, target=dict(VmInstanceId=instance),
                           https_origin=origin, entra_envelope=envelope)
            key, = home.glob('*.key')
            private = key.read_bytes()
            with patch.object(installer, 'Path', return_value=home), patch.object(
                    installer.os, 'fstat', return_value=MagicMock(st_uid=0, st_mode=0o600)):
                self.assertEqual(installer.open_entra(context, server, origin), settings)
                with self.assertRaises(FileNotFoundError):
                    installer.open_entra(context, server, origin)
                key.write_bytes(private)
                with self.assertRaises(ValueError):
                    installer.open_entra({**context, 'bundle_sha256': 'b' * 64}, server, origin)
                key.write_bytes(private)
                envelope['ciphertext_base64'] = base64.b64encode(b'invalid ciphertext').decode()
                with self.assertRaises(InvalidTag):
                    installer.open_entra(context, server, origin)
                self.assertFalse(key.exists())
            path.chmod(0o644)
            self.assertEqual(invoke().returncode, 3)
            path.chmod(0o600)
            path.write_text(path.read_text() * 2)
            self.assertEqual(invoke().returncode, 4)

    def test_stage_owns_entra_initialization_and_cannot_fall_back(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(installer, 'load_stage') as load:
            work = Path(folder)
            stage = load.return_value
            stage.stage.return_value = dict(scope='fresh-private-entra-staging',
                security_store_initialization='fresh-complete', app_containers='created-stopped')
            def compose(files):
                (work / 'compose.json').write_text(json.dumps(dict(name='test', services=dict(web=dict(env_file=files)))))
            run = MagicMock()
            args = (work, work, work, 'image', dict(https_origin='https://example.invalid'))
            settings = dict(synthetic=True)
            compose(['./runtime.env', './entra.env'])
            installer.stage_backend(*args, settings, run)
            self.assertIs(stage.stage.call_args.kwargs['entra_settings'], settings)
            stage.stage.return_value = {}
            with self.assertRaises(KeyError):
                installer.stage_backend(*args, settings, run)
            compose(['./runtime.env'])
            with self.assertRaises(ValueError):
                installer.stage_backend(*args, settings, run)
            run.assert_not_called()
            installer.stage_backend(*args, None, run)
            self.assertEqual([call.args[0] for call in run.call_args_list], ['fresh-security-store', 'create-app-containers'])

    def test_command_timeout_and_persisted_kernel_policy_stop_or_continue_in_order(self):
        kernel_value = 'vm.max_map_count=1048576\n'
        conflict = 'vm.max_map_count=65530\n'
        target = dict(SubscriptionId='subscription', VmId='/vm', VmInstanceId='instance', EnvironmentName='synthetic')
        metadata = dict(subscriptionId='subscription', resourceId='/vm', vmId='instance', tagsList=[
            dict(name='azd-solution', value='azd-santa'), dict(name='purpose', value='synthetic-vm-lab'),
            dict(name='azd-env-name', value='synthetic')])
        for persisted, timed_out in ((conflict, False), (kernel_value, False), (None, False), (None, True)):
            with self.subTest(persisted=persisted, timed_out=timed_out), tempfile.TemporaryDirectory() as folder:
                # Windows TEMP may use an 8.3 alias that the supplier guard rejects.
                root = Path(folder).resolve(strict=True)
                config = root / 'sysctl.conf'
                if persisted is not None:
                    config.write_text(persisted)
                plugin = root / 'compose'
                plugin.write_bytes(b'synthetic compose')
                opener = MagicMock()
                opener.open.return_value.__enter__.return_value = io.BytesIO(json.dumps(metadata).encode())
                commands = [
                    (['/bin/bash', str(root / 'bootstrap-host.sh')], '', 1000),
                    (['dpkg-query', '-W', '-f=${Version}', 'docker-compose-v2'], installer.COMPOSE_VERSION, 120),
                    (['dpkg-query', '-W', '-f=${Version}', 'docker.io'], installer.DOCKER_VERSION, 120),
                    (['docker', 'info', '--format', '{{json .ClientInfo.Plugins}}'],
                     json.dumps([dict(Name='compose', Path=str(plugin))]), 120),
                    (['docker', 'compose', 'run', '--help'], '', 120),
                    (['sysctl', '-w', kernel_value.strip()], '', 120),
                ]
                calls = []

                def external(args, *, timeout, **kwargs):
                    expected, stdout, limit = commands[len(calls)]
                    calls.append(args)
                    self.assertEqual((args, timeout), (expected, limit))
                    if args[0] == 'sysctl':
                        self.assertEqual(config.read_text() if config.exists() else None, persisted)
                        if timed_out:
                            raise subprocess.TimeoutExpired(['private-argv'], timeout, b'private-stdout', b'private-stderr')
                    return subprocess.CompletedProcess(args, 0, stdout, '')

                def stop_at_source(bundle, name):
                    self.assertEqual((bundle, name), (root, 'prepare_source'))
                    self.assertEqual(config.read_text(), kernel_value)
                    raise ValueError('End of offline fixture')

                def write_fixture_evidence(path, value):
                    self.assertIn(path.parent, (root, root / 'install-evidence'))
                    with path.open('x', encoding='utf-8') as output:
                        json.dump(value, output, sort_keys=True)

                # Keep the real Linux writer where its no-follow flag is available.
                evidence_writer = nullcontext()
                if not hasattr(installer.os, 'O_NOFOLLOW'):
                    evidence_writer = patch.object(installer, 'write', side_effect=write_fixture_evidence)
                clock = MagicMock()
                clock.monotonic.side_effect = [0, 1, 2, 3, 4, 5, 125.25]
                with evidence_writer, \
                     patch.object(installer.os, 'geteuid', return_value=0, create=True), patch.object(installer.os, 'umask'), \
                     patch.object(installer.platform, 'machine', return_value='x86_64'), patch.object(installer, 'ROOT', root), \
                     patch.object(installer, 'Path', return_value=root / 'absent-runtime.service'), \
                     patch.object(installer, 'verified', return_value=(dict(target=target), root)), \
                     patch.object(installer, 'validate_target'), patch.object(installer, 'SYSCTL_CONFIG', config), \
                     patch.object(installer, 'COMPOSE_PLUGIN', plugin), patch.object(installer, 'OVERRIDING_PLUGINS', ()), \
                     patch.object(installer, 'COMPOSE_SHA', hashlib.sha256(plugin.read_bytes()).hexdigest()), \
                     patch.object(installer.urllib.request, 'build_opener', return_value=opener), \
                     patch.object(installer, 'time', clock), patch.object(installer.subprocess, 'run', side_effect=external), \
                     patch.object(installer, 'load', side_effect=stop_at_source) as load:
                    with self.assertRaises(installer.InstallFailure) as failure:
                        installer.install('/synthetic/context', 'a' * 64)

                stopped = persisted == conflict or timed_out
                self.assertEqual(failure.exception.exit_status, 43 if stopped else 44)
                self.assertEqual(calls, [args for args, _, _ in (commands[:-1] if persisted == conflict else commands)])
                self.assertEqual(config.read_text() if config.exists() else None,
                                 persisted if stopped else kernel_value)
                self.assertFalse((root / 'complete.json').exists())
                receipt = root / 'install-evidence' / '006-kernel.json'
                summary = json.loads((root / 'failed.json').read_text())
                if timed_out:
                    details = dict(step=6, label='kernel', timed_out=True, timeout_seconds=120, elapsed_seconds=120.25)
                    self.assertEqual(json.loads(receipt.read_text()), details)
                    self.assertEqual({key: summary[key] for key in details}, details)
                    self.assertNotIn('private-', receipt.read_text())
                    self.assertNotIn('private-argv', (root / 'failed.json').read_text())
                elif persisted == conflict:
                    self.assertFalse(receipt.exists())
                    self.assertEqual(summary['step'], 5)
                if stopped:
                    load.assert_not_called()
                else:
                    self.assertEqual(summary['step'], 6)
                    self.assertEqual(json.loads(receipt.read_text()), dict(returncode=0, stdout='', stderr=''))
                    load.assert_called_once_with(root, 'prepare_source')

    def test_real_stage_dependencies_load_under_isolated_python(self):
        import sys
        program = '''
import importlib.util, pathlib, sys
bundle=pathlib.Path(sys.argv[1]).resolve()
assert sys.flags.isolated and str(bundle) not in sys.path
spec=importlib.util.spec_from_file_location('isolated_installer',bundle/'private_install.py')
installer=importlib.util.module_from_spec(spec);spec.loader.exec_module(installer)
stage=installer.load_stage(bundle)
assert pathlib.Path(stage.__file__).parent==bundle
namespace={};exec('from runtime_service import WORKER_HASHES',namespace)
assert set(namespace['WORKER_HASHES'])=={'azd_santa_worker_lifecycle.py','base/management/commands/runworkers.py'}
assert all(pathlib.Path(sys.modules[name].__file__).parent==bundle for name in ('prepare_zentral_eval','prepare_database_roles','runtime_service','entra_runtime','stage_runtime'))
'''
        result = subprocess.run([sys.executable, '-I', '-c', program, str(ROOT / 'experiments/server')],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_bundle_covers_runtime_helpers_and_matches_powershell_relay_inventory(self):
        import re
        spec = importlib.util.spec_from_file_location('installer_runtime_inventory', ROOT / 'experiments/server/runtime_service.py')
        runtime = importlib.util.module_from_spec(spec); spec.loader.exec_module(runtime)
        self.assertTrue(set(runtime.HELPERS) <= relay.FILES)
        self.assertIn('prepare_worker_lifecycle.py', relay.FILES)
        script = (ROOT / 'experiments/vm/PrivateVmInstall.psm1').read_text()
        literal = re.search(r'\$files = @\((.*?)\)', script, re.S).group(1)
        self.assertEqual(set(re.findall(r"'([^']+)'", literal)), relay.FILES)

    def test_activation_selects_entra_unit_for_bound_web_configuration(self):
        from unittest.mock import MagicMock
        with tempfile.TemporaryDirectory() as folder:
            bundle = Path(folder)
            manifest = bundle / 'manifest.json'
            manifest.write_bytes(b'bound-runtime')
            for name in ('operator_mfa.py', 'operator_recovery.py', 'sealed_setup.py', 'santa_admission.py'):
                (bundle / name).write_bytes(name.encode())
            runtime, entra = MagicMock(), MagicMock()
            runtime.prepare.return_value = manifest
            runtime.checked_path.side_effect = lambda path: path
            runtime.Runtime.return_value.data = {'services': {'web': {'env_file': ['./runtime.env', './entra.env']}}}
            with patch.object(installer, 'load', side_effect=lambda _, name: {'runtime_service': runtime, 'entra_runtime': entra}.get(name)):
                installer.activate_runtime(bundle, bundle / 'compose.json', bundle)
            runtime.Runtime.return_value.bind_admission_fresh.assert_called_once()
            runtime.install_unit.assert_not_called()
            entra.install.assert_called_once_with(runtime, bundle / 'entra_runtime.py', manifest,
                                                 hashlib.sha256(manifest.read_bytes()).hexdigest())

    def test_activation_binds_fresh_generation_before_install_and_stops_on_binding_failure(self):
        from unittest.mock import MagicMock
        with tempfile.TemporaryDirectory() as folder:
            bundle = Path(folder); manifest = bundle / 'manifest.json'; manifest.write_bytes(b'bound-runtime')
            for name in ('operator_mfa.py', 'operator_recovery.py', 'sealed_setup.py', 'santa_admission.py'):
                (bundle / name).write_bytes(name.encode())
            for failure in (False, True):
                with self.subTest(binding_failure=failure):
                    events = []; runtime = MagicMock(); runtime.prepare.return_value = manifest
                    def bind():
                        events.append('bind')
                        if failure: raise ValueError('Unbound generation')
                    runtime.Runtime.return_value.bind_admission_fresh.side_effect = bind
                    runtime.install_unit.side_effect = lambda *a, **kw: events.append('install')
                    with patch.object(installer, 'load', side_effect=lambda _, name: runtime if name == 'runtime_service' else None):
                        if failure:
                            with self.assertRaises(ValueError): installer.activate_runtime(bundle, bundle / 'compose.json', bundle)
                            runtime.install_unit.assert_not_called()
                        else:
                            installer.activate_runtime(bundle, bundle / 'compose.json', bundle)
                            self.assertEqual(events, ['bind', 'install'])
                            digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
                            runtime.Runtime.assert_called_once_with(manifest, digest)
                            runtime.install_unit.assert_called_once_with(manifest, digest, enable_now=True)
                    self.assertEqual(runtime.prepare.call_args.args[2]['admission'], hashlib.sha256(b'santa_admission.py').hexdigest())

    def verification_bundle(self, root, entries):
        raw = json.dumps(dict(scope='private-azd-source-v1', files=entries), sort_keys=True).encode()
        digest = hashlib.sha256(raw).hexdigest()
        folder = root / digest; folder.mkdir()
        (folder / 'bundle.json').write_bytes(raw)
        context = dict(scope='private-azd-install-v1', bundle_sha256=digest)
        context_raw = json.dumps(context).encode()
        path = folder / 'context.json'; path.write_bytes(context_raw)
        return folder, path, hashlib.sha256(context_raw).hexdigest()

    def test_worker_verifies_all_real_bundle_files_and_rejects_changed_bytes(self):
        from types import SimpleNamespace
        entries = {}
        for name in relay.FILES:
            body = (ROOT / 'experiments/server' / name).read_bytes()
            entries[name] = dict(sha256=hashlib.sha256(body).hexdigest(), base64=base64.b64encode(body).decode())
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            folder, path, digest = self.verification_bundle(root, entries)
            for name, metadata in entries.items():
                (folder / name).write_bytes(base64.b64decode(metadata['base64']))
            # Host ownership/mode are Linux-only; all names, paths and bytes are real.
            with patch.object(installer, 'ROOT', root), patch.object(Path, 'lstat', return_value=SimpleNamespace(st_uid=0, st_mode=0o100600)):
                context, actual = installer.verified(path, digest)
                self.assertEqual(actual, folder)
                self.assertEqual(context['bundle_sha256'], folder.name)
                (folder / 'zentral-source.lock.json').write_bytes(b'changed')
                with self.assertRaises(ValueError): installer.verified(path, digest)
                with patch.object(installer.os, 'geteuid', return_value=0, create=True), \
                     patch.object(installer.os, 'umask'), patch.object(installer.platform, 'machine', return_value='x86_64'), \
                     patch.object(installer.subprocess, 'run') as external, patch.object(installer, 'write') as write:
                    with self.assertRaises(installer.InstallFailure) as failure:
                        installer.install(path, digest)
                    self.assertEqual(failure.exception.exit_status, 40)
                    external.assert_not_called()
                    write.assert_not_called()

    def test_worker_rejects_paths_and_unrecognized_lock_names_before_reading_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            with patch.object(installer, 'ROOT', root):
                for name in ('../outside.py', 'nested/file.py', 'source.lock.py', 'zentral-source.lock.json.py'):
                    with self.subTest(name=name):
                        _, path, digest = self.verification_bundle(root, {name: dict(sha256='a' * 64)})
                        with self.assertRaises(ValueError): installer.verified(path, digest)

    def plugin_canary(self, allowed):
        import io
        from unittest.mock import MagicMock
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve(); canary = root / 'untrusted-compose'; canary.write_text('DO NOT EXECUTE')
            sub = '11111111-1111-4111-8111-111111111111'
            target = dict(TenantId='22222222-2222-4222-8222-222222222222', SubscriptionId=sub, EnvironmentName='synthetic',
                ResourceGroup='rg-azd-santa-vm-synthetic', VmName='vm-santa-lab',
                VmId='/subscriptions/' + sub + '/resourceGroups/rg-azd-santa-vm-synthetic/providers/Microsoft.Compute/virtualMachines/vm-santa-lab',
                VmInstanceId='33333333-3333-4333-8333-333333333333')
            metadata = dict(subscriptionId=sub, resourceId=target['VmId'], vmId=target['VmInstanceId'], tagsList=[
                dict(name=key, value=value) for key, value in {'azd-solution': 'azd-santa', 'purpose': 'synthetic-vm-lab', 'azd-env-name': 'synthetic'}.items()])
            response = MagicMock(); response.__enter__.return_value = io.BytesIO(json.dumps(metadata).encode())
            opener = MagicMock(); opener.open.return_value = response
            with patch.object(installer.os, 'geteuid', return_value=0, create=True), patch.object(installer.os, 'umask'), \
                 patch.object(installer.platform, 'machine', return_value='x86_64'), patch.object(installer, 'ROOT', root), \
                 patch.object(installer, 'verified', return_value=(dict(target=target), root)), \
                 patch.object(installer, 'OVERRIDING_PLUGINS', () if allowed else (str(canary),)), \
                 patch.object(installer, 'COMPOSE_PLUGIN', canary if allowed else root / 'absent-compose'), \
                 patch.object(installer.urllib.request, 'build_opener', return_value=opener), \
                 patch.object(installer.subprocess, 'run') as external, patch.object(installer, 'write'):
                with self.assertRaises(ValueError): installer.install('/synthetic/context', 'a' * 64)
                external.assert_not_called()

    def test_override_canary_rejected_before_bootstrap_or_plugin_metadata_execution(self):
        self.plugin_canary(False)

    def test_mismatched_allowed_plugin_rejected_before_bootstrap_or_execution(self):
        self.plugin_canary(True)

    def test_absent_allowed_plugin_preserves_fresh_path_and_exact_existing_bytes_pass(self):
        with tempfile.TemporaryDirectory() as folder:
            plugin = (Path(folder) / 'compose').resolve()
            with patch.object(installer, 'COMPOSE_PLUGIN', plugin), patch.object(installer, 'OVERRIDING_PLUGINS', ()):
                installer.reject_plugin_overrides()
                plugin.write_bytes(b'qualified synthetic bytes')
                with patch.object(installer, 'COMPOSE_SHA', hashlib.sha256(plugin.read_bytes()).hexdigest()):
                    installer.reject_plugin_overrides()

    def test_wrong_immutable_vm_fails_before_package_or_data_operations(self):
        import io
        from unittest.mock import MagicMock
        sub = '11111111-1111-4111-8111-111111111111'
        context = dict(target={'TenantId': '22222222-2222-4222-8222-222222222222', 'SubscriptionId': sub,
            'EnvironmentName': 'synthetic', 'ResourceGroup': 'rg-azd-santa-vm-synthetic', 'VmName': 'vm-santa-lab',
            'VmId': '/subscriptions/' + sub + '/resourceGroups/rg-azd-santa-vm-synthetic/providers/Microsoft.Compute/virtualMachines/vm-santa-lab',
            'VmInstanceId': '33333333-3333-4333-8333-333333333333'})
        response = MagicMock(); response.__enter__.return_value = io.BytesIO(json.dumps(dict(subscriptionId='wrong', resourceId='/wrong', vmId='wrong')).encode())
        opener = MagicMock(); opener.open.return_value = response
        with patch.object(installer.os, 'geteuid', return_value=0, create=True), patch.object(installer.os, 'umask'), \
             patch.object(installer.platform, 'machine', return_value='x86_64'), patch.object(installer, 'verified', return_value=(context, Path('/synthetic'))), \
             patch.object(installer.urllib.request, 'build_opener', return_value=opener), patch.object(installer.subprocess, 'run') as external:
            with self.assertRaises(installer.InstallFailure) as failure:
                installer.install('/synthetic/context', 'a' * 64)
            self.assertEqual(failure.exception.exit_status, 41)
            external.assert_not_called()

    def test_source_preserves_fresh_only_order_and_qualified_supplier(self):
        source = (ROOT / 'experiments/server/private_install.py').read_text()
        self.assertEqual(installer.COMPOSE_VERSION, '2.40.3+ds1-0ubuntu1~24.04.1')
        self.assertEqual(installer.DOCKER_VERSION, '29.1.3-0ubuntu3~24.04.2')
        self.assertEqual(installer.COMPOSE_SHA, 'd87a11e944c990dc9f2186115b1136c1cbffffc870845caff0cbdcce0780f41d')
        self.assertLess(source.index('stage.stage('), source.index("'operator_security_store', 'fresh'"))
        self.assertLess(source.index("'operator_security_store', 'fresh'"), source.index('activate_runtime(bundle, compose, work)', source.index('def install(')))
        self.assertNotIn('operator_access', source)
        self.assertNotIn("'migrate'", source) # Existing explicit fresh-stage API owns schema authority.


if __name__ == '__main__': unittest.main()
