"""Guest-side policy backup and replacement restore. Original Unlicense."""
import argparse
import base64
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

import operator_setup_host as host
import pilot_enrollment as pilot
import portable_policy as policy


def read(path, limit):
    pilot.private_directory(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        info = os.fstat(fd)
        host.need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                  and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= limit)
        data = f.read(limit+1)
        host.need(len(data) == info.st_size)
        return data


def publish(path, data):
    pilot.private_directory(path.parent)
    with tempfile.NamedTemporaryFile(dir=path.parent) as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
        os.link(f.name, path)
    pilot.sync_directory(path.parent)


def attest(intent):
    request, b = intent['request'], intent['binding']
    digest, _ = pilot.validate(request)
    host.need(intent['scope'] == 'one-pilot-enrollment-attempt-v1' and intent['context_sha256'] == digest
              and host.sha(pilot.canonical(b)) == request['deployment_sha256']
              and b['Origin'] == request['origin'] and b['SourceCommit'] == pilot.SOURCE
              and b['RemoteProgramSha256'] == host.sha(Path(host.__file__).read_bytes()))
    username = request['operator_username']
    host.need(username == 'entra-' + b['TenantId'] + '-' + username[-36:] and host.GUID.fullmatch(username[-36:]))
    email = username + '@example.invalid'
    recipient = request['recipient_public_key']
    context = dict(scope='azd-santa-setup-request-v1', nonce=os.urandom(32).hex(),
                   binding={k: b[k] for k in host.BINDINGS}, mode='bootstrap',
                   target_sha256=host.target(username, email),
                   recipient_sha256=host.sha(base64.b64decode(recipient, validate=True)))
    setup = dict(context=context, context_sha256=host.sha(host.encoded(context)),
                 recipient_public_key=recipient, username=username, email=email,
                 reason='Portable policy runtime verification')
    os.environ['AZD_SANTA_SETUP_REQUEST_B64'] = base64.b64encode(host.encoded(setup)).decode()
    try:
        validated, _ = host.request_from_environment()
    finally:
        del os.environ['AZD_SANTA_SETUP_REQUEST_B64']
    host.attest_metadata(b)
    return host.attest_runtime(validated)['web']


# Only the fixed worker code is passed on the command line. Data crosses local
# Docker stdin, never Azure Run Command, the container environment or a log.
WORKER = """
import sys, types, json, base64
from pathlib import Path
p = json.load(sys.stdin)
pilot = types.ModuleType('pilot')
policy = types.ModuleType('policy')
exec(p['pilot'], pilot.__dict__)
exec(p['policy'], policy.__dict__)
root = Path('/var/zentral/azd-santa-pilot-enrollment')
archive = base64.b64decode(p['archive'], validate=True) if p['archive'] is not None else None
result = policy.run(pilot, p['request'], root, base64.b64decode(p['key'], validate=True), archive)
if archive is None:
    result = {'archive': base64.b64encode(result).decode()}
print('SANTA_POLICY:' + json.dumps(result))
"""


def execute(intent, key, archive):
    web = attest(intent)
    payload = dict(pilot=Path(pilot.__file__).read_text(), policy=Path(policy.__file__).read_text(),
                   request=intent['request'], key=base64.b64encode(key).decode(),
                   archive=None if archive is None else base64.b64encode(archive).decode())
    output = host.docker(['exec', '-i', web, 'python', 'server/manage.py', 'shell',
                          '--no-imports', '-c', WORKER], input=host.encoded(payload), timeout=300)
    line, = [v for v in output.splitlines() if v.startswith(b'SANTA_POLICY:')]
    return host.loads(line[len(b'SANTA_POLICY:'):])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('backup', 'inspect', 'restore'))
    parser.add_argument('--key', required=True, type=Path)
    parser.add_argument('--intent', required=True, type=Path)
    parser.add_argument('--archive', required=True, type=Path)
    args = parser.parse_args()
    key = read(args.key, 32)
    host.need(len(key) == 32)
    intent = host.loads(read(args.intent, 16384))
    expected = policy.scope(intent['request'])
    if args.action == 'backup':
        result = execute(intent, key, None)
        archive = base64.b64decode(result['archive'], validate=True)
    else:
        archive = read(args.archive, policy.MAX_JSON + 65536)
    snapshot = policy.unpack(archive, key, expected)
    count = len(snapshot['rules'])
    if args.action == 'backup':
        publish(args.archive, archive)
    elif args.action == 'restore':
        host.need(execute(intent, key, archive) == {'restored_rules': count})
    print(json.dumps(dict(action=args.action, rules=count, bytes=len(archive))))


if __name__ == '__main__':
    try:
        main()
    except Exception:
        sys.exit('Policy operation failed or outcome unknown. Preserve the archive and inspect before retrying.')
