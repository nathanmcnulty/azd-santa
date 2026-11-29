"""Offline guard tests for hosted artifact selection and container cleanup."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import subprocess
import tempfile
from pathlib import Path
import traceback
from unittest import TestCase, mock

from rabbit_held_worker_fixture import BODY, FAULT_ID, PROVENANCE, read_json, receive_returned, verify_kombu, verify_provenance
from rabbit_recovery_fixture import OWNER_LABEL, broker, remove_container


class ProvenanceTests(TestCase):
    def setUp(self):
        self.approved = read_json(PROVENANCE)
        repo = {'id': self.approved['repository_id'], 'full_name': self.approved['repository']}
        self.run = {
            'id': self.approved['producer_run'], 'head_sha': self.approved['producer_commit'],
            'workflow_id': self.approved['producer_workflow_id'], 'path': self.approved['producer_workflow_path'],
            'event': 'workflow_dispatch', 'status': 'completed', 'conclusion': 'success',
            'repository': repo, 'head_repository': repo.copy(),
        }
        self.artifact = {
            'id': 123, 'name': self.approved['artifact_name'], 'digest': self.approved['artifact_digest'],
            'expired': False,
            'workflow_run': {
                'id': self.run['id'], 'head_sha': self.run['head_sha'],
                'repository_id': repo['id'], 'head_repository_id': repo['id'],
            },
        }

    def test_requires_the_approved_producer_and_artifact(self):
        verify_provenance(123, self.run, self.artifact, self.approved)
        for key, bad in {
            'id': 99, 'head_sha': 'a' * 40, 'workflow_id': 99, 'path': '.github/workflows/other.yml',
            'conclusion': 'failure', 'status': 'in_progress', 'head_repository': {'id': 99},
        }.items():
            with self.subTest(run_field=key), self.assertRaisesRegex(ValueError, 'Producer'):
                verify_provenance(123, {**self.run, key: bad}, self.artifact, self.approved)
        for key, bad in {
            'id': 99, 'name': 'other', 'digest': 'sha256:' + 'a' * 64, 'expired': True,
            'workflow_run': {**self.artifact['workflow_run'], 'id': 99},
        }.items():
            with self.subTest(artifact_field=key), self.assertRaisesRegex(ValueError, 'Artifact'):
                verify_provenance(123, self.run, {**self.artifact, key: bad}, self.approved)

    def test_enforces_version_and_mixin_bytes(self):
        expected = self.approved['kombu']
        verify_kombu(expected, self.approved)
        for key in expected:
            with self.subTest(field=key), self.assertRaisesRegex(ValueError, 'Kombu'):
                verify_kombu({**expected, key: 'different'}, self.approved)


def result(code=0, stdout='', stderr=''):
    return subprocess.CompletedProcess(['docker'], code, stdout, stderr)


class RedeliveryTests(TestCase):
    def test_wrong_identity_or_missing_redelivery_is_not_acknowledged(self):
        for message_id, redelivered in [('wrong', True), (FAULT_ID, False), (FAULT_ID, None)]:
            with self.subTest(message_id=message_id, redelivered=redelivered):
                message = mock.Mock(payload=BODY, properties={'message_id': message_id},
                                    delivery_info={'redelivered': redelivered})
                queue = mock.Mock()
                queue.get.return_value = message
                with self.assertRaisesRegex(RuntimeError, 'expected redelivery'):
                    receive_returned(queue)
                message.ack.assert_not_called()

    def test_extra_delivery_is_rejected_without_acknowledging_it(self):
        message = mock.Mock(payload=BODY, properties={'message_id': FAULT_ID},
                            delivery_info={'redelivered': True})
        extra = mock.Mock()
        queue = mock.Mock()
        queue.get.side_effect = [message, extra]
        with self.assertRaisesRegex(RuntimeError, 'extra delivery'):
            receive_returned(queue)
        self.assertEqual(queue.mock_calls, [
            mock.call.get(no_ack=False, accept=['json']),
            mock.call.get(no_ack=False, accept=['json']),
        ])
        message.ack.assert_called_once_with()
        extra.ack.assert_not_called()


class CleanupTests(TestCase):
    def test_failed_broker_create_never_reads_or_removes_a_foreign_container(self):
        sentinel = 'foreign-container-output'
        output = StringIO()

        def docker(arguments, **options):
            if arguments[1] == 'run':
                self.assertTrue(options['capture_output'])
                raise subprocess.CalledProcessError(125, arguments, stderr=sentinel)
            if arguments[1:3] == ['container', 'inspect']:
                return result(stdout=f'{"a" * 64} another-owner\n')
            print(sentinel)
            return result()

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with (mock.patch('rabbit_recovery_fixture.os.getuid', return_value=1000, create=True),
                  mock.patch('rabbit_recovery_fixture.subprocess.run', side_effect=docker) as run,
                  redirect_stdout(output), redirect_stderr(output),
                  self.assertRaisesRegex(RuntimeError, 'does not own') as error):
                with broker(root, root / 'data', 'held', 'user', 'synthetic'):
                    self.fail('Failed create entered the fixture')
        self.assertEqual([call.args[0][1:3] for call in run.call_args_list],
                         [['run', '--detach'], ['container', 'inspect']])
        self.assertNotIn(sentinel, output.getvalue() + ''.join(traceback.format_exception(error.exception)))

    def test_interrupted_broker_create_removes_only_the_owned_container_id(self):
        container_id = 'a' * 64

        def docker(arguments, **_):
            if arguments[1] == 'run':
                self.assertIn(f'{OWNER_LABEL}=owner', arguments)
                raise KeyboardInterrupt
            if arguments[1] == 'container':
                return result(stdout=f'{container_id} owner\n')
            return result()

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with (mock.patch('rabbit_recovery_fixture.secrets.token_hex', return_value='owner'),
                  mock.patch('rabbit_recovery_fixture.os.getuid', return_value=1000, create=True),
                  mock.patch('rabbit_recovery_fixture.subprocess.run', side_effect=docker) as run,
                  self.assertRaises(KeyboardInterrupt)):
                with broker(root, root / 'data', 'held', 'user', 'synthetic'):
                    self.fail('Interrupted create entered the fixture')
        self.assertEqual(run.call_args.args[0], ['docker', 'rm', '-f', '-v', container_id])

    def test_cleanup_tolerates_only_actual_absence(self):
        with mock.patch('rabbit_recovery_fixture.subprocess.run',
                        return_value=result(1, stderr='Error: No such container: fixture\n')) as run:
            remove_container('fixture', 'owner')
        run.assert_called_once()
        with (mock.patch('rabbit_recovery_fixture.subprocess.run',
                         return_value=result(1, stderr='Cannot connect to Docker')),
              self.assertRaises(subprocess.CalledProcessError)):
            remove_container('fixture', 'owner')

    def test_cleanup_rejects_a_different_owner_and_surfaces_remove_failure(self):
        container_id = 'a' * 64
        with (mock.patch('rabbit_recovery_fixture.subprocess.run',
                         return_value=result(stdout=f'{container_id} another-owner\n')) as run,
              self.assertRaisesRegex(RuntimeError, 'does not own')):
            remove_container('fixture', 'owner')
        run.assert_called_once()
        with (mock.patch('rabbit_recovery_fixture.subprocess.run',
                         side_effect=[result(stdout=f'{container_id} owner\n'), result(1, stderr='remove failed')]),
              self.assertRaises(subprocess.CalledProcessError)):
            remove_container('fixture', 'owner')
