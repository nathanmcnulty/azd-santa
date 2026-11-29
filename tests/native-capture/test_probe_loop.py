"""Exercise rejection of ambiguous or foreign loop backing metadata offline."""
import json
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from probe_loop import owned_loop


class LoopOwnership(unittest.TestCase):
    def test_loop_identity(self):
        backing = Path('/run/probe/control.img')
        file_info = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_nlink=1,
                                    st_ino=987, st_dev=42)
        block_info = SimpleNamespace(st_mode=stat.S_IFBLK | 0o600, st_rdev=1793)
        valid = {'name': '/dev/loop1', 'back-file': str(backing), 'back-ino': 987,
                 'back-maj:min': '0:42', 'offset': 0, 'sizelimit': 0, 'maj:min': '7:1',
                 'ro': False, 'partscan': False}
        with patch.object(Path, 'lstat', side_effect=lambda path: file_info if path == backing else block_info,
                          autospec=True), patch('probe_loop.subprocess.check_output') as query:
            def respond(loops):
                query.return_value = json.dumps({'loopdevices': loops}).encode()

            respond([])
            self.assertIsNone(owned_loop(backing))
            respond([valid])
            self.assertEqual(owned_loop(backing), ('/dev/loop1', 1793))
            respond([valid, valid])
            with self.assertRaisesRegex(ValueError, 'ambiguous'):
                owned_loop(backing)
            for key, value in {'name': '/dev/sda', 'back-file': '/run/foreign.img', 'back-ino': 988,
                               'back-maj:min': '0:43', 'offset': 512, 'sizelimit': 4096,
                               'maj:min': '7:2', 'ro': True, 'partscan': True}.items():
                with self.subTest(key=key):
                    respond([{**valid, key: value}])
                    with self.assertRaises(ValueError):
                        owned_loop(backing)


if __name__ == '__main__':
    unittest.main()
