"""Relay just the supervisor's login readiness probe over the Unix Docker socket."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
import re
import subprocess
import sys

LOGIN = '/accounts/login/'
PROBE = """
import urllib.request
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
with opener.open('http://127.0.0.1:8000/accounts/login/', timeout=2) as response:
    assert response.status == 200 and response.geturl().endswith('/accounts/login/')
"""


def serve(container):
    class Readiness(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != LOGIN:
                self.send_error(404)
                return
            try:
                result = subprocess.run(
                    ['docker', '--host', 'unix:///var/run/docker.sock', 'exec', container,
                     'python', '-IB', '-c', PROBE],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3, check=False)
                status = 200 if result.returncode == 0 else 503
            except subprocess.TimeoutExpired:
                status = 503
            self.send_response(status)
            self.end_headers()

        def log_message(self, *_):
            pass

    with HTTPServer(('127.0.0.1', 8000), Readiness) as server:
        print('ready', flush=True)
        server.serve_forever()


if __name__ == '__main__':
    container, namespace = sys.argv[1:]
    assert re.fullmatch('[a-f0-9]{64}', container)
    info = os.stat('/proc/self/ns/net')
    assert f'{info.st_dev}:{info.st_ino}' == namespace
    serve(container)
