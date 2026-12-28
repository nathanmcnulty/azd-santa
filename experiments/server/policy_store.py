"""Encrypted Santa policy snapshots in a dedicated private Blob container."""
import base64
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import time
import urllib.error
import urllib.request
import urllib.parse
from xml.etree import ElementTree
from email.utils import formatdate

import operator_setup_host as host
import policy_command as command
import portable_policy as policy

CONTAINER = 'santa-policy'
MAX_FILE = policy.MAX_JSON + 65536
NAME = re.compile(r'[0-9]{8}T[0-9]{6}Z-[a-f0-9]{32}\.santa')
IMDS = ('http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01'
        '&resource=https%3A%2F%2Fstorage.azure.com%2F')


def transfer(account, name, data=None, *, marker=''):
    host.need(re.fullmatch('[a-z0-9]{3,24}', account))
    if name is None:
        host.need(data is None)
        suffix = '?' + urllib.parse.urlencode(dict(restype='container', comp='list', marker=marker, maxresults=500))
    else:
        host.need(NAME.fullmatch(name))
        suffix = '/' + name
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), host.NoRedirect())
    with opener.open(urllib.request.Request(IMDS, headers={'Metadata': 'true'}), timeout=5) as r:
        token = host.loads(r.read(65536))['access_token']
    host.need(type(token) is str and token and not any(c.isspace() for c in token))
    headers = {'Authorization': 'Bearer ' + token, 'x-ms-date': formatdate(usegmt=True),
               'x-ms-version': '2023-11-03'}
    if data is not None:
        host.need(0 < len(data) <= MAX_FILE and data.startswith(policy.FORMAT))
        headers.update({'If-None-Match': '*', 'x-ms-blob-type': 'BlockBlob',
                        'Content-Type': 'application/octet-stream'})
    url = f'https://{account}.blob.core.windows.net/{CONTAINER}{suffix}'
    with opener.open(urllib.request.Request(url, data=data, headers=headers, method='GET' if data is None else 'PUT'), timeout=45) as r:
        host.need(r.status == (200 if data is None else 201))
        raw = r.read(MAX_FILE+1)
        host.need(len(raw) <= MAX_FILE)
        return raw


def latest(account):
    marker = ''
    selected = None
    for _ in range(100):
        raw = transfer(account, None, marker=marker)
        host.need(b'<!DOCTYPE' not in raw)
        page = ElementTree.fromstring(raw)
        host.need(page.tag == 'EnumerationResults' and page.find('Blobs') is not None)
        for item in page.findall('./Blobs/Blob/Name'):
            if item.text and NAME.fullmatch(item.text) and (selected is None or item.text > selected):
                selected = item.text
        marker = page.findtext('NextMarker')
        if not marker:
            host.need(selected is not None)
            return selected
    raise ValueError('Select a specific backup')


def backup(intent, key, account, directory):
    result = command.execute(intent, key, None)
    archive = base64.b64decode(result['archive'], validate=True)
    expected = policy.scope(intent['request'])
    contents = policy.unpack(archive, key, expected)
    # Compare decrypted policy, since each backup has a fresh random nonce.
    last = directory / 'last.json'
    repaired = False
    previous_stamp = None
    if os.path.lexists(last):
        saved = host.loads(command.read(last, 1024))
        if saved['account'] == account and saved['scope'] == expected:
            previous_stamp = saved['name'].split('-', 1)[0]
            try:
                previous = transfer(account, saved['name'])
            except urllib.error.HTTPError as error:
                if error.code != 404 or error.headers.get('x-ms-error-code') != 'BlobNotFound':
                    raise
                previous = b''
            repaired = hashlib.sha256(previous).hexdigest() != saved['sha256']
            if not repaired and policy.unpack(previous, key, expected) == contents:
                return dict(action='unchanged', name=saved['name'], bytes=len(previous))
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    # A manual backup can follow the timer within one second. The random
    # suffix cannot tell which version is newer. Never publish out of order.
    if stamp == previous_stamp:
        time.sleep(1)
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    host.need(previous_stamp is None or stamp > previous_stamp)
    name = stamp + '-' + os.urandom(16).hex() + '.santa'
    transfer(account, name, archive)
    host.need(transfer(account, name) == archive)
    record = dict(account=account, name=name, scope=expected, sha256=hashlib.sha256(archive).hexdigest())
    temporary = directory / ('.verified-' + os.urandom(16).hex())
    command.publish(temporary, policy.encode(record))
    os.replace(temporary, last)
    command.pilot.sync_directory(directory)
    return dict(action='backed-up', name=name, bytes=len(archive), replaced_invalid_copy=repaired)


def recover(intent, key, account, name, restore):
    command.attest(intent)
    archive = transfer(account, name)
    count = len(policy.unpack(archive, key, policy.scope(intent['request']))['rules'])
    if restore:
        host.need(command.execute(intent, key, archive) == {'restored_rules': count})
    return dict(action='restored' if restore else 'inspected', name=name, rules=count)


def main():
    import argparse
    import fcntl
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('backup', 'inspect', 'restore'))
    parser.add_argument('--directory', required=True, type=Path)
    parser.add_argument('--name')
    args = parser.parse_args()
    folder = command.pilot.private_directory(args.directory)
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        key = command.read(folder / 'recovery.key', 32)
        host.need(len(key) == 32)
        intent = host.loads(command.read(folder / 'export.mobileconfig.intent.json', 16384))
        account = command.read(folder / 'account', 64).decode('ascii').strip()
        host.need(re.fullmatch('[a-z0-9]{3,24}', account))
        if args.action == 'backup':
            host.need(args.name is None)
            result = backup(intent, key, account, folder)
        else:
            host.need(args.name and NAME.fullmatch(args.name))
            result = recover(intent, key, account, args.name, args.action == 'restore')
        print(json.dumps(result))
    finally:
        os.close(fd)


if __name__ == '__main__':
    try:
        main()
    except Exception:
        raise SystemExit('Policy storage operation failed or unconfirmed. Check the last verified archive.') from None
