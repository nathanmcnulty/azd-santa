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
    print(json.dumps({'scope': 'synthetic-native-capture-mount-preflight',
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
