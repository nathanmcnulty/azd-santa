"""Portable Santa settings for the pinned one-Mac Zentral pilot. Original Unlicense.

Run in the attested Django process. Only the policy belongs in the archive.
The replacement has its own operator, enrollment, HTTPS origin and credentials.
"""
import gzip
import hashlib
import io
import json
import os
import re
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FORMAT = b'azd-santa-policy-v1\0'
MAX_JSON = 8 * 1024 * 1024
MAX_RULES = 10000
SETTINGS = ('batch_size', 'full_sync_interval', 'sync_incident_severity')
RULE_FIELDS = ('policy', 'description', 'custom_msg', 'custom_url', 'serial_numbers',
               'excluded_serial_numbers', 'primary_users', 'excluded_primary_users')
# Do not silently drop settings outside the supported Monitor profile.
DEFAULTS = dict(client_mode=1, client_certificate_auth=False, enable_bundles=False,
                enable_transitive_rules=False, allowed_path_regex='', blocked_path_regex='',
                event_detail_source='LOCAL', event_detail_url='', event_detail_text='',
                block_usb_mount=False, remount_usb_mode=[], voting_realm_id=None,
                default_voting_weight=0, default_ballot_target_types=[], banned_threshold=-26,
                partially_allowlisted_threshold=5, globally_allowlisted_threshold=50,
                allow_unknown_shard=100, enable_all_event_upload_shard=0)


def require(ok, reason='Invalid portable Santa policy'):
    if not ok:
        raise ValueError(reason)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def scope(request):
    # Preserve identity across replacement without carrying an old secret or server URL.
    fields = ['source_commit', 'operator_username', 'serial', 'hardware_uuid']
    return hashlib.sha256(encode([request[k] for k in fields])).hexdigest()


def validate(policy, expected):
    require(type(expected) is str and re.fullmatch('[0-9a-f]{64}', expected))
    require(type(policy) is dict and set(policy) == {'scope', 'settings', 'rules'}
            and policy['scope'] == expected, 'Backup belongs to another device, operator or revision')
    cfg = policy['settings']
    require(type(cfg) is dict and set(cfg) == set(SETTINGS)
            and all(type(x) is int for x in cfg.values())
            and 5 <= cfg['batch_size'] <= 100 and 60 <= cfg['full_sync_interval'] <= 86400)
    rows = policy['rules']
    require(type(rows) is list and len(rows) <= MAX_RULES)
    seen = set()
    for row in rows:
        require(type(row) is dict and set(row) == set(RULE_FIELDS) | {'type', 'identifier', 'ruleset'})
        kind, ident, action = row['type'], row['identifier'], row['policy']
        require(type(ident) is str and 0 < len(ident) <= 256 and type(action) is int
                and action in (1, 2, 3, 5) and (kind, ident, action) not in seen)
        patterns = {'BINARY': '[0-9a-f]{64}', 'CERTIFICATE': '[0-9a-f]{64}',
                    'CDHASH': '[0-9a-f]{40}', 'TEAMID': '[A-Z0-9]{10}',
                    'SIGNINGID': '(?:platform|[A-Z0-9]{10}):[^\\s\\x00]+'}
        require(kind in patterns and re.fullmatch(patterns[kind], ident))
        require(action != 5 or kind in ('BINARY', 'SIGNINGID', 'CDHASH'))
        seen.add((kind, ident, action))
        require(row['ruleset'] is None or type(row['ruleset']) is str and 0 < len(row['ruleset']) <= 256)
        require(all(type(row[k]) is str for k in RULE_FIELDS[1:4]))
        for k in RULE_FIELDS[4:]:
            require(type(row[k]) is list and all(type(v) is str and v for v in row[k]))
    require(len(encode(policy)) <= MAX_JSON)


def pack(policy, key):
    require(len(key) == 32)
    validate(policy, policy['scope'])
    nonce = os.urandom(12)
    data = gzip.compress(encode(policy), mtime=0)
    return FORMAT + nonce + AESGCM(key).encrypt(nonce, data, FORMAT)


def unpack(blob, key, expected):
    require(len(key) == 32 and blob.startswith(FORMAT) and len(blob) <= MAX_JSON + 65536)
    start = len(FORMAT)
    plain = AESGCM(key).decrypt(blob[start:start+12], blob[start+12:], FORMAT)
    with gzip.GzipFile(fileobj=io.BytesIO(plain)) as stream:
        raw = stream.read(MAX_JSON + 1)
    require(len(raw) <= MAX_JSON)
    policy = json.loads(raw)
    require(encode(policy) == raw)
    validate(policy, expected)
    return policy


def snapshot(db, cfg, expected):
    require(all(getattr(cfg, k) == v for k, v in DEFAULTS.items()),
            'Unsupported configuration. Keep the previous backup.')
    for model in (db.ScopedClientMode, db.ScopedPathRegex, db.VotingGroup):
        require(not model.objects.filter(configuration=cfg).exists(), 'Scoped overrides or voting in use')
    rows = []
    rules = db.Rule.objects.filter(configuration=cfg).select_related('target', 'ruleset').prefetch_related(
        'tags', 'excluded_tags')
    for rule in rules[:MAX_RULES+1]:
        require(not (rule.is_voting_rule or rule.cel_expr or rule.tags.exists() or rule.excluded_tags.exists()),
                'Unsupported voting, CEL or tag rule. Keep the previous backup.')
        rows.append(dict(type=rule.target.type, identifier=rule.target.identifier,
                         ruleset=rule.ruleset.name if rule.ruleset_id else None,
                         **{k: getattr(rule, k) for k in RULE_FIELDS}))
    policy = dict(scope=expected, settings={k: getattr(cfg, k) for k in SETTINGS}, rules=sorted(rows, key=encode))
    validate(policy, expected)
    return policy


def restore(db, cfg, enrollment, machines, policy):
    cfg = db.Configuration.objects.select_for_update().get(pk=cfg.pk)
    secret = type(enrollment.secret).objects.select_for_update().get(pk=enrollment.secret_id)
    require(not machines and secret.request_count == 0 and db.Configuration.objects.count() == 1
            and db.Enrollment.objects.count() == 1 and not db.Rule.objects.exists()
            and not db.EnrolledMachine.objects.exists(), 'Restore requires an unused replacement')
    current = snapshot(db, cfg, policy['scope'])
    require(current['settings'] == {k: cfg._meta.get_field(k).get_default() for k in SETTINGS},
            'Replacement configuration already customized')
    apply(db, cfg, policy)


def apply(db, cfg, policy):
    for k in SETTINGS:
        setattr(cfg, k, policy['settings'][k])
    cfg.full_clean()
    cfg.save()
    for row in policy['rules']:
        target, _ = db.Target.objects.get_or_create(type=row['type'], identifier=row['identifier'])
        group = None
        if row['ruleset'] is not None:
            group, _ = db.RuleSet.objects.get_or_create(name=row['ruleset'])
        rule = db.Rule(configuration=cfg, target=target, ruleset=group,
                       **{k: row[k] for k in RULE_FIELDS})
        rule.full_clean(exclude=['ruleset'] if group is None else [])
        rule.save(force_insert=True)
    cfg.refresh_from_db()
    require(snapshot(db, cfg, policy['scope']) == policy, 'Restored policy differs')


def run(pilot, request, root, key, archive=None):
    """Backup by default. Restore only before the replacement enrollment is used."""
    from django.db import connection, transaction
    from zentral.contrib.santa import models as db
    expected = scope(request)
    restoring = archive is not None
    policy = unpack(archive, key, expected) if restoring else None
    with transaction.atomic(durable=True):
        with connection.cursor() as cursor:
            cursor.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ' +
                           ('' if restoring else ' READ ONLY'))
        if not restoring:
            # Scheduled reads have no browser session. Require the attested web
            # runtime, original enrollment checkpoint and still-active operator.
            from accounts.models import User
            from django.conf import settings
            import azd_santa_operator as auth
            operator = User.objects.get(username=request['operator_username'])
            config = settings.AZD_SANTA_ENTRA
            require(config['origin'] == request['origin'] and auth._entra_user(operator, config))
            digest, _ = pilot.validate(request)
            folder = pilot.private_directory(pilot.private_directory(root) / digest)
            require(pilot.read_private(folder / 'request.json') == request)
            cfg, enrollment, _ = pilot.projection(request, status=True)
            pilot.validate_envelope(pilot.read_private(folder / 'sealed.json'), request, cfg.pk, enrollment.pk)
            return pack(snapshot(db, cfg, expected), key)
        # Restore requires a current operator login just like enrollment.
        pilot.run(request, root, 'status')
        cfg, enrollment, machines = pilot.projection(request, status=True)
        restore(db, cfg, enrollment, machines, policy)
        return {'restored_rules': len(policy['rules'])}
