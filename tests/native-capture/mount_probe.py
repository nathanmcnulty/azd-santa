"""No-secret hosted storage preflight for the exact native capture producer."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
from types import SimpleNamespace

PRODUCER = 'e40c1d00f3f0e3320bf70aed2d88bee7c217ac2a23c7f19bcf2783c910b555e0'
VOLUMES = ('postgres_data', 'redis_data', 'rabbitmq_data', 'elasticsearch_data',
           'media_data', 'elasticsearch_snapshots')
DOCKER = ['docker', '--host', 'unix:///var/run/docker.sock']


def require(condition, stage):
    if not condition:
        raise ValueError(stage)


def private_ancestry(path):
    require(path == path.resolve(strict=True), 'canonical ancestry')
    for directory in (path, *path.parents):
        info = directory.stat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                'root-owned ancestry')


def docker_call(_label, args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=15)


def exact_mount(path, mounts):
    matches = [mount for mount in mounts if Path(mount['point']) == path]
    require(len(matches) == 1, 'one exact fixture mount')
    mount = matches[0]
    require(mount['root'] == '/'
            and mount['device'] == f'{os.major(path.stat().st_dev)}:{os.minor(path.stat().st_dev)}',
            'fixture mount root and device')
    return mount


def private_tmpfs(path, mounts, owner):
    private_ancestry(path)
    mount = exact_mount(path, mounts)
    require(mount['filesystem'] == 'tmpfs' and mount['source'] == owner
            and 'noswap' in mount['super_options'].split(',')
            and {'nosuid', 'nodev', 'noexec'} <= set(mount['options'].split(','))
            and stat.S_IMODE(path.stat().st_mode) == 0o700, 'owned private noswap tmpfs')
    require(not any(Path(item['point']).is_relative_to(path) and item != mount for item in mounts),
            'no nested mounts on tmpfs')


def volatile_control(producer, controls, scratch, snapshot, volume_paths, mounts, args):
    backing, ancestor, loop = map(Path, args[:3])
    owner, host_namespace, host_tmp = args[3:]
    namespace = os.readlink('/proc/self/ns/mnt')
    require(namespace != host_namespace, 'actual systemd mount namespace')
    tmp = Path('/tmp').stat()
    private_tmp = sys.argv[6] == 'true'
    require((f'{tmp.st_dev}:{tmp.st_ino}' != host_tmp) == private_tmp, 'actual PrivateTmp view')
    # Isolated mode omits the script directory from sys.path.
    helpers = runpy.run_path(str(Path(__file__).with_name('probe_loop.py')))
    extent = helpers['EXTENT']
    private_tmpfs(backing.parent, mounts, owner)
    private_tmpfs(scratch, mounts, owner)
    require(backing.resolve(strict=True) == backing and backing.stat().st_dev == backing.parent.stat().st_dev,
            'backing file on verified tmpfs')
    require(backing.stat().st_size == extent and backing.stat().st_blocks * 512 >= extent,
            'allocated backing extent')
    require(helpers['owned_loop'](backing) == (str(loop), loop.stat().st_rdev), 'exact loop association')
    sectors = Path('/sys/dev/block', helpers['device_number'](loop.stat().st_rdev), 'size')
    require(int(sectors.read_text()) * 512 == extent, 'loop block extent')
    space = os.statvfs(backing.parent)
    require(space.f_bavail * space.f_frsize >= 128 * 1024**2, 'backing tmpfs headroom')

    private_ancestry(ancestor)
    require(stat.S_IMODE(ancestor.stat().st_mode) == 0o700 and controls.parent.parent == ancestor,
            'private ext4 ancestor')
    mount = exact_mount(ancestor, mounts)
    require(mount['filesystem'] == 'ext4' and mount['source'] == str(loop)
            and snapshot['runtime_control']['mount'] == mount
            and ancestor.stat().st_dev == loop.stat().st_rdev, 'verified ext4 source and st_dev')
    require(not any(Path(item['point']).is_relative_to(ancestor) and item != mount for item in mounts),
            'no exact or nested mounts on selected controls')
    for path in (ancestor, backing.parent, *volume_paths.values()):
        require(not (scratch.is_relative_to(Path(path)) or Path(path).is_relative_to(scratch))
                and scratch.stat().st_dev != Path(path).stat().st_dev, 'separate volatile output')
    require(all(snapshot[name]['device'] != ancestor.stat().st_dev for name in (*VOLUMES, 'unit')),
            'dedicated control device')

    attempt = controls.parent / 'backup-caller-mount-probe'
    attempt.mkdir(mode=0o700)
    marker = attempt / 'attempt.json'
    payload = b'{"scope":"synthetic-mount-probe"}\n'
    try:
        with marker.open('xb') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
            producer['check_descriptor_mount'](stream.fileno(), snapshot['runtime_control'])
        producer['checked_file'](marker, private=True)
        evidence = producer['mount_snapshot']({'marker': marker})['marker']
        require(evidence['mount'] == mount and marker.read_bytes() == payload, 'attempt evidence readback')
    finally:
        marker.unlink(missing_ok=True)
        attempt.rmdir()
    return {'volatile_control': True, 'control_device': mount['device'],
            'backing_extent_bytes': extent, 'attempt_marker_verified': True,
            'mount_namespace': namespace}


def main():
    path, controls, unit, scratch = map(Path, sys.argv[1:5])
    project = sys.argv[5]
    require(hashlib.sha256(path.read_bytes()).hexdigest() == PRODUCER, 'exact producer bytes')
    producer = runpy.run_path(str(path))
    private_ancestry(controls.parent)
    private_ancestry(unit.parent)
    private_ancestry(scratch)
    for directory in (controls.parent, controls.parent.parent, scratch):
        require(stat.S_IMODE(directory.stat().st_mode) == 0o700, 'private scratch mode')
    producer['checked_file'](controls, private=True)
    producer['checked_file'](unit, within_root=False)
    runtime = SimpleNamespace(command=DOCKER, call=docker_call, project=project,
                              data={'volumes': dict.fromkeys(VOLUMES)})
    volume_paths = producer['volume_paths'](runtime)
    snapshot = producer['mount_snapshot']({**volume_paths, 'runtime_control': controls, 'unit': unit})
    mountinfo = producer['parse_mountinfo'](Path('/proc/self/mountinfo').read_bytes())
    scratch_mount = max((mount for mount in mountinfo if scratch.is_relative_to(mount['point'])),
                        key=lambda mount: len(Path(mount['point']).parts))
    require(scratch_mount['filesystem'] == 'tmpfs', 'volatile output covering mount')
    require(len(Path('/proc/swaps').read_text().splitlines()) == 1
            or 'noswap' in scratch_mount['super_options'].split(','), 'volatile output swap policy')
    require(os.statvfs(scratch).f_bavail * os.statvfs(scratch).f_frsize >= 640 * 1024**2,
            'volatile output minimum capture headroom')
    destination = scratch / 'capture'
    require(not destination.exists() and not destination.is_symlink(), 'fresh capture destination')
    # Exercise the file readback ancestry on the same volatile parent without
    # creating the producer's destination or writing private material.
    probe = scratch / 'ownership-probe'
    probe.touch(mode=0o600, exist_ok=False)
    try:
        producer['checked_file'](probe, private=True, within_root=False)
    finally:
        probe.unlink()
    proof = {}
    if len(sys.argv) > 7:
        proof = volatile_control(producer, controls, scratch, snapshot, volume_paths, mountinfo, sys.argv[7:])
    print(json.dumps({**proof, 'private_tmp': sys.argv[6] == 'true', 'scope': 'synthetic-native-capture-mount-preflight',
                      'runtime_control_filesystem': snapshot['runtime_control']['mount']['filesystem'],
                      'unit_filesystem': snapshot['unit']['mount']['filesystem'],
                      'docker_volume_filesystems': sorted({snapshot[name]['mount']['filesystem']
                                                           for name in VOLUMES}),
                      'docker_volumes': len(VOLUMES), 'volatile_output': True}, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        sys.exit('Mount preflight rejected: ' + (str(error) if type(error) is ValueError else type(error).__name__))
