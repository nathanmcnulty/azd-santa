"""Read-only, single-phase evidence for the selected initialized Linux guest."""
import argparse
from contextlib import contextmanager, ExitStack
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import runpy
import stat
from subprocess import TimeoutExpired
import sys
import tempfile
import time

ROOT = Path('/var/lib/azd-santa-qualification')
ID = r'[a-f0-9]{64}'
BOOT = r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}'
SERVICES = ('db', 'redis', 'rabbitmq', 'elastic', 'web', 'workers', 'celery')
LABEL = 'com.docker.compose.'
CONTAINER_FORMAT = '\t'.join(
    '{{json ' + field + '}}' for field in (
        '.Id', '.Image', '.HostConfig.RestartPolicy.Name',
        *(f'(index .Config.Labels "{LABEL}{key}")' for key in
          ('project', 'service', 'oneoff', 'project.config_files', 'project.working_dir')),
        '.State.Status', '.RestartCount', '.State.OOMKilled'))
# Mount options and container environments are intentionally absent.
MOUNT_FORMAT = ('{{range .Mounts}}\t{{json .Type}}\t{{json .Name}}\t{{json .Source}}\t'
                '{{json .Destination}}\t{{json .RW}}{{end}}')
VOLUME_FORMAT = ('{{json .Name}}\t{{json .Driver}}\t{{json .Mountpoint}}\t'
                 '{{json (index .Labels "com.docker.compose.project")}}\t'
                 '{{if .Options}}true{{else}}false{{end}}')
STATS_FORMAT = '{{.ID}}\t{{.MemUsage}}\t{{.CPUPerc}}'


def require(condition):
    if not condition:
        raise ValueError('Footprint evidence boundary failed')


def checked_source(name):
    path = Path(__file__).absolute().with_name(name)
    require(path.is_relative_to(ROOT) and path == path.resolve(strict=True))
    for item in (path, *path.parents):
        info = item.stat()
        require(info.st_uid == 0 and not info.st_mode & 0o022)
    require(path.is_file())
    return path


def checked_helper(name):
    # Execute checked source without consulting a sibling bytecode cache.
    return runpy.run_path(str(checked_source(name)))


def read_proc(name):
    with (Path('/proc') / name).open(encoding='ascii') as stream:
        data = stream.read(65537)
    return data if len(data) <= 65536 else ''


def integer(value):
    return int(value) if re.fullmatch(r'[0-9]{1,20}', value) else None


def field(raw, name, suffix=''):
    matches = re.findall(r'^' + re.escape(name) + r'[ \t]+([0-9]{1,20})'
                         + suffix + r'[ \t]*$', raw, re.M)
    return integer(matches[0]) if len(matches) == 1 else None


def host_counters(read=read_proc):
    memory = read('meminfo')
    total = field(memory, 'MemTotal:', r'[ \t]+kB')
    available = field(memory, 'MemAvailable:', r'[ \t]+kB')
    if total == 0 or (total is not None and available is not None and available > total):
        total = available = None
    line = read('stat').splitlines()
    words = line[0].split() if line else []
    # guest and guest_nice are already in user and nice.
    cpu = tuple(map(integer, words[1:9])) if words[:1] == ['cpu'] and len(words) >= 9 else ()
    return {'ram_total_bytes': None if total is None else total * 1024,
            'ram_available_bytes': None if available is None else available * 1024,
            'oom_kill_count': field(read('vmstat'), 'oom_kill')}, (cpu if None not in cpu else ())


def cpu_activity(previous, current):
    if not previous or not current:
        return None
    delta = [end - start for start, end in zip(previous, current)]
    total = sum(delta)
    if min(delta) < 0 or total <= 0:
        return None
    return round(100 * (total - delta[3] - delta[4]) / total, 2)


@contextmanager
def storage_directory(path):
    require(path.is_absolute() and path == path.resolve(strict=True))
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        yield fd
    finally:
        os.close(fd)


def directory_identity(fd):
    info = os.fstat(fd)
    mount = field(read_proc(f'self/fdinfo/{fd}'), 'mnt_id:')
    require(mount is not None and mount > 0)
    return info.st_dev, info.st_ino, mount


def filesystem(fd):
    fs = os.fstatvfs(fd)
    require(0 <= fs.f_bavail <= fs.f_bfree <= fs.f_blocks and fs.f_frsize > 0)
    return {'total_bytes': fs.f_blocks * fs.f_frsize,
            'used_bytes': (fs.f_blocks - fs.f_bfree) * fs.f_frsize,
            'free_bytes': fs.f_bfree * fs.f_frsize,
            'available_bytes': fs.f_bavail * fs.f_frsize}


def rows(raw):
    return [tuple(json.loads(value) for value in line.split('\t'))
            for line in raw.splitlines() if line]


class Guest:
    def __init__(self, runtime, command, path, digest):
        self.runtime, self.command, self.path, self.digest = runtime, command, path, digest
        self.manifest, self.data = runtime['load_manifest'](path, digest)
        self.compose = Path(self.manifest['compose'])
        self.project = self.manifest['project']
        self.boot = self.boot_id()
        self.docker_root = Path(self.docker('info', '--format', '{{.DockerRootDir}}').strip())
        self.images = {
            ref: self.docker('image', 'inspect', '--format', '{{.Id}}', ref).strip()
            for ref in {service['image'] for service in self.data['services'].values()}}
        require(all(re.fullmatch('sha256:' + ID, image) for image in self.images.values()))
        self.volumes = {name: self.docker_root / 'volumes' / (self.project + '_' + name) / '_data'
                        for name in self.data['volumes']}
        self.storage = {'root': Path('/'), 'compose': self.compose.parent,
                        'conf': self.compose.parent / 'conf', 'docker': self.docker_root, **self.volumes}
        self.identities = None

    def verify_volumes(self):
        expected = [(self.project + '_' + name, 'local', str(path), self.project, False)
                    for name, path in self.volumes.items()]
        actual = rows(self.docker('volume', 'inspect', '--format', VOLUME_FORMAT,
                                  *(row[0] for row in expected)))
        require(len(actual) == len(expected) and set(actual) == set(expected)
                and all(row[-1] is False for row in actual))

    def verify_mounts(self, name, fields):
        expected = []
        for spec in self.runtime['VOLUMES'][name]:
            source, target, *flags = spec.split(':')
            if source == './conf':
                expected.append(('bind', '', str(self.storage['conf']), target, False))
            else:
                expected.append(('volume', self.project + '_' + source, str(self.volumes[source]),
                                 target, not flags))
        require(len(fields) == 5 * len(expected))
        actual = []
        for index in range(0, len(fields), 5):
            kind, source_name, path, target, writable = fields[index:index + 5]
            require(type(writable) is bool)
            if kind == 'bind' and source_name is None:
                source_name = ''
            actual.append((kind, source_name, path, target, writable))
        require(set(actual) == set(expected))

    def docker(self, *args, timeout=2):
        return self.command(self.runtime['DOCKER'] + list(args), timeout)

    @staticmethod
    def boot_id():
        boot = read_proc('sys/kernel/random/boot_id').strip()
        require(re.fullmatch(BOOT, boot))
        return boot

    def inspect(self):
        ids = self.docker('ps', '--all', '--quiet', '--no-trunc',
                          '--filter', 'label=' + LABEL + 'project=' + self.project,
                          '--filter', 'label=' + LABEL + 'oneoff=False').split()
        require(len(set(ids)) == len(ids) == len(SERVICES) and all(re.fullmatch(ID, cid) for cid in ids))
        states = {}
        for cid, image, restart_policy, project, service, oneoff, config, workdir, status, restarts, oom, *mount_fields in rows(
                self.docker('container', 'inspect', '--format', CONTAINER_FORMAT + MOUNT_FORMAT, *ids)):
            require(service in SERVICES and service not in states and cid in ids and
                    project == self.project and oneoff == 'False' and config == str(self.compose) and
                    workdir == str(self.compose.parent) and restart_policy == 'no' and
                    image == self.images[self.data['services'][service]['image']])
            self.verify_mounts(service, mount_fields)
            states[service] = {'id': cid, 'image_id': image,
                               'state': status if status in ('created', 'running', 'paused', 'restarting',
                                                             'removing', 'exited', 'dead') else None,
                               'restart_count': restarts if type(restarts) is int and restarts >= 0 else None,
                               'oom_killed': oom if type(oom) is bool else None}
        require(set(states) == set(SERVICES) and {state['id'] for state in states.values()} == set(ids))
        identities = {name: (state['id'], state['image_id']) for name, state in states.items()}
        if self.identities is None:
            self.identities = identities
        require(identities == self.identities)
        return states

    def stats(self, states):
        selected = {state['id']: state for state in states.values() if state['state'] == 'running'}
        for state in states.values():
            state.update(memory_usage=None, cpu_percent=None)
        if not selected:
            return
        try:
            raw = self.docker('stats', '--no-stream', '--no-trunc', '--format', STATS_FORMAT,
                              *selected, timeout=5)
        except (ValueError, OSError, TimeoutExpired):
            return
        seen = set()
        for line in raw.splitlines():
            cid, memory, cpu = line.split('\t')
            require(cid in selected and cid not in seen)
            seen.add(cid)
            # Docker can emit its zero placeholder if a container stopped after inspect.
            # A zero/unknown memory report cannot disambiguate the placeholder.
            match = re.fullmatch(r'([0-9]{1,10}(?:\.[0-9]{1,6})?)(B|KiB|MiB|GiB|TiB) / '
                                 r'[0-9]{1,10}(?:\.[0-9]{1,6})?(?:B|KiB|MiB|GiB|TiB)', memory)
            if match and float(match[1]) > 0:
                selected[cid]['memory_usage'] = match[1] + match[2]
                if re.fullmatch(r'[0-9]{1,8}(?:\.[0-9]{1,6})?%', cpu):
                    selected[cid]['cpu_percent'] = float(cpu[:-1])

    def verify(self, storage):
        manifest, _ = self.runtime['load_manifest'](self.path, self.digest)
        require(manifest == self.manifest and self.boot_id() == self.boot)
        self.inspect()
        self.verify_volumes()
        self.storage_sample(storage, counters=False)

    def storage_sample(self, storage, *, counters=True):
        disks = {}
        for name, path in self.storage.items():
            with storage_directory(path) as fd:
                identity = directory_identity(fd)
                require(identity == storage[name])
                device = identity[0]
                if counters and device not in disks:
                    disks[device] = filesystem(fd)
        return disks

    def collect(self, phase, interval, intervals, *, ready=lambda: None):
        # Keep the original directories and mounts referenced for the entire
        # window so their inode and mount IDs cannot be recycled after removal.
        with ExitStack() as pinned:
            storage = {name: directory_identity(pinned.enter_context(storage_directory(path)))
                       for name, path in self.storage.items()}
            return self.collect_window(phase, interval, intervals, ready, storage)

    def collect_window(self, phase, interval, intervals, ready, storage):
        self.verify(storage)
        started = datetime.now(timezone.utc).isoformat()
        origin = time.monotonic()
        previous_cpu, previous_oom = (), None
        samples = []
        # A final host boundary sample needs no trailing stats delay. Independently
        # sampled container readings belong to the preceding start of each interval.
        for index in range(intervals + 1):
            target = origin + index * interval
            time.sleep(max(0, target - time.monotonic()))
            timestamp = time.monotonic()
            require(timestamp - target <= 1)
            host, cpu = host_counters()
            oom = host['oom_kill_count']
            host['cpu_busy_percent'] = cpu_activity(previous_cpu, cpu)
            host['oom_kill_delta'] = (oom - previous_oom if oom is not None and
                                     previous_oom is not None and oom >= previous_oom else None)
            previous_cpu, previous_oom = cpu, oom
            disks = self.storage_sample(storage)
            containers = self.inspect()
            self.verify_volumes()
            stats_start = time.monotonic() if index < intervals else None
            if index < intervals:
                self.stats(containers)
            else:
                for state in containers.values():
                    state.update(memory_usage=None, cpu_percent=None)
            samples.append({'elapsed_seconds': round(timestamp - origin, 6), 'host': host,
                            'filesystems': {str(device): value for device, value in disks.items()},
                            'container_stats_window_elapsed_seconds': None if stats_start is None else
                            [round(stats_start - origin, 6), round(time.monotonic() - origin, 6)],
                            'containers': containers})
            if index == 0:
                ready()
        self.verify(storage)
        available = [s['host']['ram_available_bytes'] for s in samples if s['host']['ram_available_bytes'] is not None]
        oom_deltas = [s['host']['oom_kill_delta'] for s in samples[1:] if s['host']['oom_kill_delta'] is not None]
        return {'schema': 'azd-santa-vm-footprint-v1', 'operator_phase': phase,
                'started_utc': started, 'interval_seconds': interval, 'intervals': intervals,
                'boot_id': self.boot, 'manifest_sha256': self.digest,
                'compose_sha256': self.manifest['files'][str(self.compose)],
                'compose_project': self.project, 'source_commit': self.manifest['source_commit'],
                'storage_devices': {name: identity[0] for name, identity in storage.items()}, 'samples': samples,
                'summary': {'min_observed_available_bytes': min(available, default=None),
                            'available_ram_samples': len(available),
                            'cpu_intervals_observed': sum(s['host']['cpu_busy_percent'] is not None for s in samples),
                            'oom_intervals_observed': len(oom_deltas),
                            'oom_kill_delta': sum(oom_deltas) if len(oom_deltas) == intervals else None,
                            'stats_sample_opportunities_per_service': intervals,
                            'container_stats_observed': {
                                name: {key: sum(s['containers'][name][key] is not None for s in samples)
                                       for key in ('memory_usage', 'cpu_percent')} for name in SERVICES}}}


def publish(runtime, output, receipt):
    directory = Path(tempfile.mkdtemp(prefix='santa-footprint-', dir=output))
    pending = directory / 'receipt.pending'
    completed = directory / 'receipt.json'
    try:
        runtime['private_write'](pending, receipt)
        os.link(pending, completed, follow_symlinks=False)
    finally:
        pending.unlink(missing_ok=True)
    runtime['sync_directory'](directory)
    runtime['sync_directory'](output)
    return completed


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--manifest', required=True, type=Path)
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--phase', required=True, choices=('idle', 'startup', 'synthetic-load'))
    parser.add_argument('--interval-seconds', type=int, choices=range(10, 61), default=10,
                        metavar='10..60')
    parser.add_argument('--intervals', type=int, choices=range(1, 31), required=True, metavar='1..30')
    parser.add_argument('--output-dir', required=True, type=Path)
    args = parser.parse_args(argv)
    if not re.fullmatch(ID, args.sha256):
        parser.error('Expected the approved lowercase SHA-256')
    return args


def main():
    args = arguments()
    try:
        require(sys.flags.isolated and sys.platform == 'linux' and os.geteuid() == 0)
        output = args.output_dir
        require(output.is_absolute() and output == output.resolve(strict=True) and output.is_dir())
        require(output.stat().st_uid == os.geteuid() and stat.S_IMODE(output.stat().st_mode) == 0o700)
        require(all(p.stat().st_uid == 0 and not p.stat().st_mode & 0o022 for p in output.parents))
        checked_source(Path(__file__).name)
        runtime = checked_helper('runtime_service.py')
        backup = checked_helper('cold_backup.py')
        # An empty CLI configuration and fixed PATH prevent context, plugins and
        # caller-provided Docker/Compose settings from redirecting commands.
        environment = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'DOCKER_CONFIG': '/dev/null', 'LC_ALL': 'C'}

        def command(argv, timeout):
            return backup['command'](argv, environment, timeout=timeout).stdout

        guest = Guest(runtime, command, args.manifest, args.sha256)
        receipt = guest.collect(args.phase, args.interval_seconds, args.intervals,
                                ready=lambda: print('Baseline sampled. Window in progress.',
                                                    file=sys.stderr, flush=True))
        print(publish(runtime, output, receipt))
    except (ValueError, OSError, RuntimeError, TypeError, KeyError, TimeoutExpired):
        raise SystemExit('Footprint collection or receipt publication failed.') from None


if __name__ == '__main__':
    main()
