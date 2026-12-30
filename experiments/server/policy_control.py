"""Operator-side handoff for an approved one-Mac policy store."""
import base64
import gzip
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

sys.path.insert(0, str(Path(__file__).resolve().parent))
import operator_setup_host as host
import policy_command as command
import policy_setup as setup
import policy_store as store

FILES = ('policy_store.py', 'operator_setup_host.py', 'pilot_enrollment.py',
         'portable_policy.py', 'policy_command.py', 'policy_setup.py')


def az(sub, *args):
    result = subprocess.run(['az', *args, '--subscription', sub, '--only-show-errors', '-o', 'json'],
                            capture_output=True, timeout=900, check=True)
    return host.loads(result.stdout)


def verify(b, account):
    sub = b['SubscriptionId']
    selected = az(sub, 'account', 'show')
    host.need(selected['id'] == sub and selected['tenantId'] == b['TenantId']
              and selected['environmentName'] == 'AzureCloud' and selected['state'] == 'Enabled'
              and selected['user']['name'] == account and selected['user']['type'] == 'user')
    vm = az(sub, 'vm', 'show', '--resource-group', b['ResourceGroup'], '--name', b['VmName'])
    host.need(vm['id'].lower() == b['VmId'].lower() and vm['vmId'] == b['VmInstanceId']
              and vm['tags']['azd-env-name'] == b['EnvironmentName']
              and vm['tags']['azd-solution'] == 'azd-santa' and vm['location'] == 'westus2'
              and host.GUID.fullmatch(vm['identity']['principalId']))
    identity = vm['identity']
    operators = identity.get('userAssignedIdentities') or {}
    expected = (f"/subscriptions/{sub}/resourceGroups/{b['ResourceGroup']}/providers/"
                "Microsoft.ManagedIdentity/userAssignedIdentities/id-santa-operator")
    host.need((identity['type'] == 'SystemAssigned' and not operators) or
              (identity['type'].replace(' ', '') == 'SystemAssigned,UserAssigned'
               and [key.lower() for key in operators] == [expected.lower()]))


def program(payload):
    sources = {name: Path(__file__).with_name(name).read_text() for name in FILES}
    data = base64.b64encode(gzip.compress(host.encoded([sources, payload]))).decode()
    script = f"""set -eu
umask 077
/usr/bin/python3 -I -B - <<'SANTA_POLICY'
import base64,gzip,json,sys,tempfile
from pathlib import Path
try:
 sources,payload=json.loads(gzip.decompress(base64.b64decode('{data}')))
 with tempfile.TemporaryDirectory(dir='/run') as folder:
  for name in {FILES!r}:
   (Path(folder)/name).write_text(sources[name])
  sys.path.insert(0,folder)
  import policy_setup
  result=policy_setup.run(payload)
 print('SANTA_POLICY:'+json.dumps(result))
except Exception:
 sys.exit('Policy operation unconfirmed. Inspect the deployment.')
SANTA_POLICY
"""
    host.need(len(script.encode()) <= 65536)
    return script


def send(payload, account):
    b = payload['intent']['binding']
    verify(b, account)
    with tempfile.NamedTemporaryFile(mode='w', suffix='.sh') as f:
        f.write(program(payload))
        f.flush()
        response = az(b['SubscriptionId'], 'vm', 'run-command', 'invoke', '-g', b['ResourceGroup'],
                      '-n', b['VmName'], '--command-id', 'RunShellScript', '--scripts', '@'+f.name)
    host.need(all(row['code'].lower().endswith('/succeeded') for row in response['value']))
    line, = [s for row in response['value'] for s in row['message'].splitlines() if s.startswith('SANTA_POLICY:')]
    return host.loads(line[len('SANTA_POLICY:'):])


def handoff(intent, account, name, key, operator):
    context = setup.label(intent, account, name)
    payload = dict(intent=intent, account=account, name=name)
    recipient = send(dict(payload, action='recipient'), operator)
    host.need(recipient['context'] == context.decode())
    raw = base64.b64decode(recipient['public'], validate=True)
    public = serialization.load_der_public_key(raw)
    host.need(isinstance(public, rsa.RSAPublicKey) and public.key_size == 3072 and public.public_numbers().e == 65537)
    sealed = public.encrypt(key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                             algorithm=hashes.SHA256(), label=context))
    action = 'backup' if name == 'backup-now' else 'install'
    result = send(dict(payload, action=action, kid=host.sha(raw),
                       sealed=base64.b64encode(sealed).decode()), operator)
    host.need(store.NAME.fullmatch(result['name']))
    if action == 'backup':
        host.need(result['action'] in ('backed-up', 'unchanged') and type(result['bytes']) is int
                  and 0 < result['bytes'] <= store.MAX_FILE)
        return dict(action=result['action'], name=result['name'], bytes=result['bytes'])
    host.need(result['timer'] == 'hourly')
    if name:
        host.need(result['action'] == 'restored' and (name == 'latest' or result['name'] == name))
    else:
        host.need(result['action'] == 'backed-up')
    return dict(action=result['action'], name=result['name'], timer='hourly')


def load_recovery(path, sub, tenant):
    saved = host.loads(command.read(path, 2048))
    host.need(saved['subscription'] == sub and saved['tenant'] == tenant
              and re.fullmatch('[a-z0-9-]{2,32}', saved['source'])
              and re.fullmatch('stsp[a-z0-9]{13}', saved['account'])
              and len(base64.b64decode(saved['key'], validate=True)) == 32)
    return saved


def check_store(sub, source, recovery):
    restore = recovery is not None
    group = 'rg-azd-santa-policy-' + source
    exists = az(sub, 'group', 'exists', '-n', group)
    host.need(exists is restore)
    if restore:
        resource = az(sub, 'group', 'show', '-n', group)
        host.need(resource['tags'] == {'azd-santa-policy': source} and resource['location'] == 'westus2')
        storage = az(sub, 'storage', 'account', 'show', '-g', group, '-n', recovery['account'])
        rules = storage['networkRuleSet']
        host.need(rules['defaultAction'] == 'Deny' and not rules['ipRules'] and rules['bypass'] == 'None')
        prefix = f'/subscriptions/{sub}/resourcegroups/'
        for rule in rules['virtualNetworkRules']:
            subnet = rule.get('virtualNetworkResourceId', rule.get('id', '')).lower()
            host.need(subnet.startswith(prefix))
            group_name, rest = subnet[len(prefix):].split('/', 1)
            host.need(re.fullmatch('rg-azd-santa-vm-[a-z0-9-]{2,32}', group_name)
                      and rest == 'providers/microsoft.network/virtualnetworks/vnet-santa-lab/subnets/host')
            # Do not cut off another VM on a subsequent replacement.
            host.need(az(sub, 'group', 'exists', '-n', group_name) is False)
        host.need(storage['tags'] == resource['tags'] and storage['location'] == 'westus2'
                  and storage['allowSharedKeyAccess'] is False and storage['allowBlobPublicAccess'] is False)


def provision(b, operator, path, restore):
    sub = b['SubscriptionId']
    verify(b, operator)
    if restore:
        record = load_recovery(path, sub, b['TenantId'])
    else:
        command.pilot.private_directory(path.parent)
        host.need(not os.path.lexists(path))
        record = dict(subscription=sub, tenant=b['TenantId'], source=b['EnvironmentName'],
                      key=base64.b64encode(os.urandom(32)).decode())
    source = record['source']
    check_store(sub, source, record if restore else None)
    template = Path(__file__).resolve().parents[1] / 'policy-store/main.bicep'
    deployment = az(sub, 'deployment', 'sub', 'create', '--location', 'westus2', '--name',
                    'santa-policy-' + b['EnvironmentName'], '--template-file', str(template),
                    '--parameters', 'sourceEnvironment='+source, 'vmEnvironment='+b['EnvironmentName'],
                    'location=westus2')
    account = deployment['properties']['outputs']['storageAccount']['value']
    host.need(re.fullmatch('stsp[a-z0-9]{13}', account))
    if restore:
        host.need(account == record['account'])
    else:
        command.publish(path, host.encoded(dict(record, account=account)))
    return account


def main():
    mode, path, operator, selector, environment, subscription, tenant = sys.argv[1:]
    path = Path(path)
    host.need(path.is_absolute() and not any((folder/'.git').exists() for folder in path.parents))
    host.need(host.GUID.fullmatch(subscription) and host.GUID.fullmatch(tenant)
              and re.fullmatch('[a-z0-9][a-z0-9-]{1,31}', environment))
    restore = selector != 'new'
    host.need(not restore or selector == 'latest' or store.NAME.fullmatch(selector))
    if mode == 'preflight':
        record = load_recovery(path, subscription, tenant) if restore else None
        check_store(subscription, record['source'] if restore else environment, record)
        return
    if mode == 'location':
        record = load_recovery(path, subscription, tenant)
        print(json.dumps(dict(source=record['source'], account=record['account'])))
        return
    if mode == 'plan':
        command.pilot.private_directory(path.parent)
        if restore:
            load_recovery(path, subscription, tenant)
        else:
            host.need(not os.path.lexists(path))
        return
    value = host.loads(sys.stdin.buffer.read(16385))
    b = value['binding']
    host.need(b['SubscriptionId'] == subscription and b['TenantId'] == tenant and b['EnvironmentName'] == environment
              and b['ResourceGroup'] == 'rg-azd-santa-vm-' + environment and b['VmName'] == 'vm-santa-lab')
    if mode == 'provision':
        print(provision(b, operator, path, restore))
    else:
        host.need(mode in ('enroll', 'backup') and value['context_sha256'] == host.sha(command.pilot.canonical(value['request'])))
        record = load_recovery(path, subscription, tenant)
        host.need(restore or record['source'] == environment)
        name = 'backup-now' if mode == 'backup' else (selector if restore else None)
        print(json.dumps(handoff(value, record['account'], name,
                                 base64.b64decode(record['key'], validate=True), operator)))


if __name__ == '__main__':
    try:
        main()
    except Exception:
        raise SystemExit('Policy operation unconfirmed. Inspect the VM and policy store before retrying.') from None
