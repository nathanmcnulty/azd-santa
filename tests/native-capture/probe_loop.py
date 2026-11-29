"""Ownership checks shared by the volatile mount probe and its cleanup."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

EXTENT = 1024**3


def device_number(device):
    return f'{os.major(device)}:{os.minor(device)}'


def owned_loop(backing):
    info = backing.lstat()
    if not (stat.S_ISREG(info.st_mode) and info.st_uid == 0
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1):
        raise ValueError('private backing file identity')
    raw = subprocess.check_output(
        ['losetup', '--json', '--list', '--associated', str(backing), '--output',
         'NAME,BACK-FILE,BACK-INO,BACK-MAJ:MIN,OFFSET,SIZELIMIT,MAJ:MIN,RO,PARTSCAN'],
        timeout=10,
    )
    loops = json.loads(raw)['loopdevices']
    if not loops:
        return None
    if len(loops) != 1:
        raise ValueError('ambiguous loop association')
    loop = loops[0]
    name = loop['name']
    if not re.fullmatch(r'/dev/loop[0-9]+', name):
        raise ValueError('loop device name')
    block = Path(name).lstat()
    if not (stat.S_ISBLK(block.st_mode) and loop['maj:min'] == device_number(block.st_rdev)
            and loop['back-file'] == str(backing) and loop['back-ino'] == info.st_ino
            and loop['back-maj:min'] == device_number(info.st_dev)
            and loop['offset'] == 0 and loop['sizelimit'] == 0
            and not loop['ro'] and not loop['partscan']):
        raise ValueError('loop backing identity or extent mismatch')
    return name, block.st_rdev


if __name__ == '__main__':
    binding = owned_loop(Path(sys.argv[1]))
    if binding is not None:
        print(binding[0])
