"""Offline proc, Docker CLI and publication fixtures for one footprint phase."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'experiments/server'))
import collect_vm_footprint as footprint
import runtime_service


class FakeCLI:
    project = 'santa-zentral-eval-012345abcdef'
    image = 'sha256:' + 'a' * 64
    ids = {name: str(i) * 64 for i, name in enumerate(footprint.SERVICES, 1)}

    def __init__(self, root):
        self.root = root
        self.compose = root / 'compose.json'
        self.data = {'volumes': {}, 'services': {}}
        self.calls = []
        self.running = False
        self.drift = None
        self.malformed_stats = False
        self.manifest = {'project': self.project, 'compose': str(self.compose),
                         'files': {str(self.compose): 'c' * 64}, 'source_commit': 'b' * 40,
                         'private_field': 'fixture-secret'}
        for name, specs in runtime_service.VOLUMES.items():
            self.data['services'][name] = {'image': self.image}
            for spec in specs:
                source = spec.split(':')[0]
                if source != './conf':
                    self.data['volumes'][source] = {}
                    (self.volume(source)).mkdir(parents=True, exist_ok=True)

    def volume(self, source):
        return self.root / 'volumes' / (self.project + '_' + source) / '_data'

    def load(self, path, digest):
        if digest != 'd' * 64 or self.drift == 'manifest':
            raise ValueError('fixture-secret')
        return self.manifest, self.data

    def runtime(self):
        return dict(DOCKER=runtime_service.DOCKER, VOLUMES=runtime_service.VOLUMES,
                    load_manifest=self.load, private_write=runtime_service.private_write,
                    sync_directory=runtime_service.sync_directory)

    @staticmethod
    def encode(rows):
        return '\n'.join('\t'.join(map(json.dumps, row)) for row in rows)

    def __call__(self, argv, timeout):
        assert argv[:3] == ['docker', '--host', 'unix:///var/run/docker.sock']
        args = argv[3:]
        self.calls.append(args)
        assert 0 < timeout <= 5
        if args[0] == 'ps':
            assert args[1:] == ['--all', '--quiet', '--no-trunc',
                                '--filter', 'label=com.docker.compose.project=' + self.project,
                                '--filter', 'label=com.docker.compose.oneoff=False']
            return '\n'.join(('8' * 64 if self.drift == 'id' and name == 'db' else cid)
                             for name, cid in self.ids.items())
        if args[:2] == ['container', 'inspect']:
            if args[3] == footprint.CONTAINER_FORMAT:
                return self.encode([
                    ('8' * 64 if self.drift == 'id' and name == 'db' else cid, self.image,
                     'no', self.project, name, 'False',
                     'fixture-secret' if self.drift == 'config' else str(self.compose),
                     str(self.root), 'running' if self.running and name == 'db' else 'created', None, False)
                    for name, cid in self.ids.items()])
            assert args[3] == footprint.MOUNT_FORMAT
            name = next(name for name, cid in self.ids.items() if cid == args[4])
            mounts = []
            for spec in runtime_service.VOLUMES[name]:
                source, target, *_ = spec.split(':')
                mounts.append(('bind', '', str(self.root / 'conf'), target, False) if source == './conf' else
                              ('volume', self.project + '_' + source, str(self.volume(source)), target, True))
            return self.encode(mounts)
        if args[:2] == ['image', 'inspect']:
            assert args[2:] == ['--format', '{{.Id}}', self.image]
            return self.image
        if args[:2] == ['volume', 'inspect']:
            name = args[-1].removeprefix(self.project + '_')
            return self.encode([(args[-1], 'local', str(self.volume(name)), self.project, 0)])
        if args[0] == 'info':
            assert args[1:] == ['--format', '{{.DockerRootDir}}']
            return str(self.root)
        if args[0] == 'stats':
            assert args[1:] == ['--no-stream', '--no-trunc', '--format', footprint.STATS_FORMAT, self.ids['db']]
            return self.ids['db'] + ('\t0B / 0B\t0.00%' if self.malformed_stats else '\t1.2MiB / 3GiB\t130.5%')
        raise AssertionError(args)


class FootprintTests(unittest.TestCase):
    def test_proc_parsing_and_valid_deltas(self):
        counters, cpu = footprint.host_counters({
            'meminfo': 'MemTotal: 8192 kB\nMemAvailable: 4096 kB\n',
            'stat': 'cpu 20 2 9 40 10 0 0 0 9 1\n', 'vmstat': 'oom_kill 2\n',
        }.__getitem__)
        self.assertEqual(counters, dict(ram_total_bytes=8388608, ram_available_bytes=4194304, oom_kill_count=2))
        self.assertEqual(footprint.cpu_activity((10, 2, 9, 30, 10, 0, 0, 0), cpu), 50)
        for previous in ((), cpu, (20, 2, 9, 40, 11, 0, 0, 0)):
            self.assertIsNone(footprint.cpu_activity(previous, cpu))
        counters, cpu = footprint.host_counters(lambda _: 'MemAvailable: 2 MB\ncpu bogus\noom_kill ?')
        self.assertFalse(cpu)
        self.assertTrue(all(value is None for value in counters.values()))

    def test_window_and_exclusive_private_publication(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cli = FakeCLI(root)
            cli.running = True
            clock = [100.]
            def sleep(seconds):
                clock[0] += seconds
            with patch.object(footprint.Guest, 'boot_id', return_value='fixture-boot'), \
                 patch.object(footprint.time, 'monotonic', side_effect=lambda: clock[0]), \
                 patch.object(footprint.time, 'sleep', side_effect=sleep), \
                 patch.object(footprint, 'host_counters', side_effect=[
                     ({'ram_available_bytes': 20, 'oom_kill_count': 4}, (0, 0, 0, 0, 0, 0, 0, 0)),
                     ({'ram_available_bytes': 10, 'oom_kill_count': None}, (1, 0, 0, 1, 0, 0, 0, 0))]):
                guest = footprint.Guest(cli.runtime(), cli, root / 'manifest.json', 'd' * 64)
                receipt = guest.collect('startup', 10, 1)
            first = footprint.publish(cli.runtime(), root, receipt)
            second = footprint.publish(cli.runtime(), root, receipt)
            self.assertNotEqual(first, second)
            self.assertEqual(first.stat().st_mode & 0o777, 0o600)
            self.assertEqual(first.parent.stat().st_mode & 0o777, 0o700)
            self.assertEqual(list(first.parent.iterdir()), [first])
            self.assertNotIn('fixture-secret', first.read_text())
            observed = json.loads(first.read_text())
            self.assertEqual(observed['summary']['min_observed_available_bytes'], 10)
            self.assertIsNone(observed['summary']['oom_kill_delta'])
            self.assertEqual(observed['samples'][1]['host']['cpu_busy_percent'], 50)
            self.assertEqual(observed['samples'][0]['containers']['db']['memory_usage'], '1.2MiB')
            self.assertIsNone(observed['samples'][0]['containers']['web']['cpu_percent'])
            self.assertIsNone(observed['samples'][1]['containers']['db']['cpu_percent'])
            self.assertEqual(observed['summary']['container_stats_observed']['db']['cpu_percent'], 1)
            self.assertEqual(set(observed['samples'][0]['filesystems']), set(map(str, guest.devices.values())))
            def failed_write(path, data):
                path.write_text('incomplete')
                raise OSError('interrupted')
            with self.assertRaises(OSError):
                footprint.publish({**cli.runtime(), 'private_write': failed_write}, root, receipt)
            self.assertEqual(set(root.glob('santa-footprint-*/*')), {first, second})

    def test_identity_and_missing_runtime_stats(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(footprint.Guest, 'boot_id', return_value='boot'):
            root = Path(temp)
            cli = FakeCLI(root)
            guest = footprint.Guest(cli.runtime(), cli, root / 'manifest.json', 'd' * 64)
            initial = guest.inspect()
            guest.stats(initial)
            self.assertFalse(any(call[0] == 'stats' for call in cli.calls))
            cli.running = cli.malformed_stats = True
            current = guest.inspect()
            guest.stats(current)
            self.assertIsNone(current['db']['memory_usage'])
            self.assertIsNone(current['db']['cpu_percent'])
            for drift in ('id', 'config'):
                cli.drift = drift
                with self.assertRaises(ValueError):
                    guest.inspect()
            with patch.object(footprint.Guest, 'boot_id', return_value='different'):
                with self.assertRaises(ValueError):
                    guest.verify()
            cli.drift = 'manifest'
            with self.assertRaises(ValueError):
                guest.verify()

    def test_bounded_inputs(self):
        base = ['--manifest', '/manifest', '--sha256', 'd' * 64, '--output-dir', '/out']
        self.assertEqual(footprint.arguments(base + ['--phase', 'idle', '--intervals', '1']).interval_seconds, 10)
        for extra in (['--intervals', '0'], ['--intervals', '31'],
                      ['--intervals', '1', '--interval-seconds', '9'],
                      ['--intervals', '1', '--interval-seconds', '61'],
                      ['--intervals', '1', '--phase', 'other']):
            with self.subTest(extra=extra), patch('sys.stderr'), self.assertRaises(SystemExit):
                footprint.arguments(base + ['--phase', 'startup'] + extra)


if __name__ == '__main__':
    unittest.main()
