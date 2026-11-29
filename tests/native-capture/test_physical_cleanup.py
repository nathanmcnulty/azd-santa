"""Run the real fixture driver through staged and unsettled cleanup paths."""
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import physical_restore as restore


class StageCollision(Exception):
    pass


class FixtureStop(Exception):
    pass


class Cleanup(unittest.TestCase):
    def drive(self, collide):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            runtime, scratch = root / 'runtime', root / 'scratch'
            scratch.mkdir()
            def stage_runtime(*args, **kwargs):
                runtime.mkdir()
                (runtime / 'compose.json').write_text('{"name":"santa-zentral-eval-0123456789ab"}')
                if collide:
                    raise StageCollision('Existing foreign volume')
            def manage(*args):
                raise FixtureStop('Stop after a successful stage')

            rehearse = SimpleNamespace(
                BASE={'commit': '88e67b3ce49033aab028029937a6e14f7c489073'},
                SERVER=root, DOCKER=restore.DOCKER, ORIGIN='synthetic',
                stage_runtime=SimpleNamespace(stage=stage_runtime), manage=manage,
                build=lambda *args: 'image',
                compose=lambda config: restore.DOCKER + ['compose', '-f', str(config)])
            prepare = SimpleNamespace(render=lambda *args: None, unpack=lambda *args: root)
            with (patch.object(sys, 'path', sys.path.copy()),
                  patch.dict(sys.modules, rehearse=rehearse, prepare=prepare),
                  patch.object(restore, 'UNIT', root / 'absent.service'),
                  patch.object(restore, 'fixture', return_value={'TARGET': {}}),
                  patch.object(restore, 'checked'), patch.object(restore.shutil, 'copyfile'),
                  patch.object(restore, "stage"),
                  patch.object(restore, 'run') as command):
                production = root / 'experiments/server'
                production.mkdir(parents=True)
                (production / 'restore_quarantine.py').write_text(restore.HISTORICAL)
                with self.assertRaises(StageCollision if collide else FixtureStop):
                    restore.proof(root, root, root / 'archive', runtime, scratch, '', '', 'owner')
                self.assertTrue((runtime / 'compose.json').is_file())
                if collide:
                    command.assert_not_called()
                else:
                    command.assert_called_once_with(
                        rehearse.compose(runtime / 'compose.json') + ['down', '--volumes', '--timeout', '45'],
                        seconds=160)

    def test_collision_after_config_write_never_touches_docker(self):
        self.drive(collide=True)

    def test_successful_source_stage_is_torn_down(self):
        self.drive(collide=False)


if __name__ == '__main__':
    unittest.main()
