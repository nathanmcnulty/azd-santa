"""Candidate-disk guest command and failure fixtures. No Docker or Azure calls."""
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import Mock, patch

import test_https_edge  # Adds the server experiment directory to sys.path.
import vm_candidate_runtime as guest


class CandidateRuntime(unittest.TestCase):
    def test_imds_gates_forward_stage_and_original_resume_to_distinct_disks(self):
        selection = dict(vm_id='/VM', vm_instance_id='instance', original_disk_id='/OLDDISK',
                         candidate_disk_id='/NEWDISK')
        metadata = dict(resourceId='/vm', vmId='instance', storageProfile={
            'dataDisks': [], 'osDisk': {'managedDisk': {'id': '/newdisk'}}})
        guest.attest_target(selection, metadata)
        with self.assertRaises(ValueError):
            guest.attest_target(selection, metadata, original=True)
        metadata['storageProfile']['osDisk']['managedDisk']['id'] = '/olddisk'
        guest.attest_target(selection, metadata, original=True)
        with self.assertRaises(ValueError):
            guest.attest_target(selection, metadata)

    def test_changes_only_three_images_and_runs_owner_plan_before_migration(self):
        old_image, new_image = ('sha256:' + x*64 for x in 'ab')
        data = {'services': {name: {'image': old_image, 'restart': 'no'}
                             for name in guest.APPS + guest.BACKING}, 'volumes': {'data': {}}}
        result = guest.candidate_compose(data, new_image)
        for name in guest.APPS + guest.BACKING:
            self.assertEqual(result['services'][name]['image'], new_image if name in guest.APPS else old_image)
            self.assertEqual(data['services'][name]['image'], old_image)
        runtime = Mock(command=['docker', 'compose'], helpers=set())
        digest = 'b' * 64
        runtime.call.return_value.stdout = 'SANTA_MIGRATION_PLAN:' + digest + '\n'
        guest.migrate(runtime, Path('/private/migration.env'), digest)
        self.assertEqual([call.args[0] for call in runtime.call.call_args_list], ['migration-plan', 'migration-apply'])
        for call, applying in zip(runtime.call.call_args_list, (False, True)):
            command = call.args[1]
            self.assertIn('--env-from-file', command)
            self.assertNotIn('--service-ports', command)
            self.assertIn('apply=' + str(applying), command[-1])
        self.assertEqual(runtime.stop_helpers.call_count, 2)
        runtime.oneoff.assert_called_once_with('verify-restricted-runtime-role', ['server/manage.py', 'operator_database', 'check'])

    def test_unreviewed_migration_is_never_submitted(self):
        runtime = Mock(command=['docker', 'compose'], helpers=set())
        runtime.call.return_value.stdout = 'SANTA_MIGRATION_PLAN:' + 'a'*64
        with self.assertRaises(ValueError):
            guest.migrate(runtime, Path('/private/migration.env'), 'b'*64)
        self.assertEqual([call.args[0] for call in runtime.call.call_args_list], ['migration-plan'])
        runtime.oneoff.assert_not_called()

    def test_original_resume_uses_the_original_controller_and_only_once(self):
        runtime, old = Mock(), Mock()
        runtime.manifest_path = Path('/private/old/manifest.json')
        runtime.data = {'services': {'web': {'image': 'sha256:' + 'a'*64}}}
        old.Runtime.return_value = runtime
        selection = {'original_controller': '/private/old/runtime_service.py',
                     'original_controller_sha256': '1'*64, 'original_manifest': str(runtime.manifest_path),
                     'original_manifest_sha256': '2'*64, 'original_generation_sha256': '3'*64}
        raw = json.dumps(selection).encode()
        with (patch.object(guest, 'pinned'), patch.object(guest, 'load_controller', return_value=old),
              patch.object(guest, 'checked_unit'), patch.object(guest, 'closed_listener'),
              patch.object(guest, 'cold_selection'), patch.object(guest, 'ready'),
              patch.object(guest, 'metadata'), patch.object(guest, 'attest_target')):
            self.assertTrue(guest.original_operation('resume-original', selection, raw, guest.sha(raw))['guest_verified'])
            self.assertTrue(guest.original_operation('observe-original', selection, raw, guest.sha(raw))['guest_verified'])
        old.Runtime.assert_called_with(selection['original_manifest'], selection['original_manifest_sha256'])
        runtime.backup_module.return_value.resume_original.assert_called_once_with(runtime)

    def test_admits_the_new_generation_only_after_successful_migration(self):
        self.exercise_stage(fail=False)

    def test_migration_failure_preserves_journal_and_never_admits_candidate(self):
        self.exercise_stage(fail=True)

    def exercise_stage(self, *, fail):
        old_image, new_image = ('sha256:' + x*64 for x in 'ab')
        ids = {name: 'original-' + name for name in guest.APPS + guest.BACKING}
        candidate_ids = {**ids, **{name: 'candidate-' + name for name in guest.APPS}}
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            work = base / 'candidate'
            unit = base / 'runtime.service'
            unit.write_bytes(b'old unit')
            (base / 'supervisor.lock').touch()
            (base / 'db.env').write_text('POSTGRES_USER=zentral_owner\nPOSTGRES_PASSWORD=owner\n')
            (base / 'runtime.env').write_text('POSTGRES_USER=zentral_runtime\nPOSTGRES_PASSWORD=runtime\n')
            owner = b'POSTGRES_USER=zentral_owner\nPOSTGRES_PASSWORD=owner\n'
            original = Mock(binding={'compose': str(base / 'compose.json')},
                            data={'services': {name: {'image': old_image} for name in guest.APPS}},
                            manifest_path=base / 'manifest.json')
            generation = base / 'generation.json'
            generation.write_bytes(b'candidate generation')
            candidate = Mock(command=['docker', 'compose'], digest='3'*64, manifest_path=base / 'candidate-manifest.json',
                             binding={'compose': str(base / 'candidate-compose.json'),
                                      'files': {str(base / 'candidate-compose.json'): '4'*64}},
                             rendered={'services': {'db': {'environment': {'POSTGRES_USER': 'owner',
                                                                          'POSTGRES_DB': 'zentral'}}}})
            candidate.inspect.return_value = candidate_ids
            candidate.bind_admission_fresh.return_value = generation
            old, new = Mock(), Mock(COMMIT='target')
            old.private_write.side_effect = new.private_write.side_effect = lambda path, value: path.write_text(json.dumps(value))
            selection = {'image_id': new_image, 'migration_env_sha256': '1'*64, 'migration_plan_sha256': '2'*64,
                         'candidate_disk': {'id': '/fixture'}, 'snapshot_unique_id': 'fixture',
                         'original_generation_sha256': '5'*64, 'candidate_revision': '6'*64}
            with (patch.object(guest, 'UNIT', unit),
                  patch.object(guest, 'checked_unit'), patch.object(guest, 'closed_listener'),
                  patch.object(guest, 'cold_selection', return_value=ids),
                  patch.object(guest, 'secure_file', side_effect=lambda path, **_: path.read_bytes()),
                  patch.object(guest, 'pinned', return_value=owner), patch.object(guest, 'verify_image'),
                  patch.object(guest, 'prepare_workspace', return_value=candidate),
                  patch.object(guest, 'attest_target'), patch.object(guest, 'metadata'),
                  patch.object(guest, 'ready'),
                  patch.object(guest, 'migrate', side_effect=RuntimeError('fixture migration failure') if fail else None)):
                if fail:
                    with self.assertRaisesRegex(RuntimeError, 'fixture migration failure'):
                        guest.stage(old, new, original, {'plan_sha256': 'fixture'}, work, {}, {}, selection)
                else:
                    receipt = guest.stage(old, new, original, {'plan_sha256': 'fixture'}, work, {}, {}, selection)
            self.assertEqual((work / 'prior-runtime.service').read_bytes(), b'old unit')
            if fail:
                candidate.bind_admission_fresh.assert_not_called()
                new.install_unit.assert_not_called()
                self.assertFalse((work / 'complete.json').exists())
                self.assertEqual(json.loads((work / 'failed.json').read_text())['state'], 'requires-disk-rollback')
                self.assertEqual(original.call.call_args.args[0], 'stop-cloned-dependencies')
            else:
                candidate.bind_admission_fresh.assert_called_once()
                new.install_unit.assert_called_once_with(candidate.manifest_path, candidate.digest)
                self.assertEqual(receipt['image_id'], new_image)
                self.assertEqual(json.loads((work / 'complete.json').read_text()), receipt)
            commands = [call.args for call in candidate.call.call_args_list]
            create = next(argv for label, argv in commands if label == 'create-candidate-apps')
            self.assertIn('--no-start', create)
            self.assertIn('--no-deps', create)


if __name__ == '__main__':
    unittest.main()
