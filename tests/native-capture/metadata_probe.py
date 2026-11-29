"""Use the exact prior responder and producer from immutable rehearsal source."""
import ast
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import runpy
import sys


def checked(path, digest):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError('Pinned rehearsal input drift')
    return data


def fixture(path):
    data = checked(path, '2cdde62f78d36b32655f322ab453e7357b7bfe390ed8e25524a4fea7ac5f47a0')
    tree = ast.parse(data)
    # Importing the whole earlier rehearsal would load unrelated image and
    # successor tooling. Execute only its immutable constants and handler.
    names = {'METADATA', 'TARGET'}
    nodes = [node for node in tree.body if
             (isinstance(node, ast.Assign) and len(node.targets) == 1
              and isinstance(node.targets[0], ast.Name) and node.targets[0].id in names)
             or (isinstance(node, ast.ClassDef) and node.name == 'SyntheticMetadata')]
    if len(nodes) != 3:
        raise ValueError('Invalid pinned metadata fixture')
    scope = {'BaseHTTPRequestHandler': BaseHTTPRequestHandler, 'json': json}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), 'exec'), scope)
    return scope


def main():
    mode, checkout = sys.argv[1:]
    root = Path(checkout)
    scope = fixture(root / 'capture_rehearsal.py')
    if mode == 'serve':
        with HTTPServer((scope['METADATA'], 80), scope['SyntheticMetadata']) as server:
            server.serve_forever()
        return
    producer = root / 'cold_backup.py'
    checked(producer, 'e40c1d00f3f0e3320bf70aed2d88bee7c217ac2a23c7f19bcf2783c910b555e0')
    if mode == 'pins':
        return
    if mode != 'verify':
        raise ValueError('Invalid metadata probe mode')
    target = scope['TARGET']
    result = runpy.run_path(str(producer))['host_identity'](target)
    boot_id = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    if result != {**target, 'boot_id': boot_id}:
        raise ValueError('Exact producer rejected synthetic identity readback')


if __name__ == '__main__':
    main()
