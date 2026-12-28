"""Original operator policy for the pinned private Zentral core build.

Human browser access requires a fresh, factor-bound proof. API automation retains
dedicated service identities and upstream PBAC; device sync has its own authority.
Installed by the image builder, never by a customer editing Django settings.
Original work released under the Unlicense.
"""
import json
import os
import re
import secrets
import time
from contextlib import nullcontext
from datetime import timezone

import pyotp
from django.contrib.auth import get_user_model, logout
from django.core import signing
from django.core.cache import caches
from django.core.exceptions import ImproperlyConfigured, PermissionDenied
from django.db import transaction
from django.http import HttpResponse, HttpResponseRedirect, QueryDict
from django.urls import Resolver404, resolve, reverse
from django.utils.crypto import constant_time_compare, salted_hmac

LOCAL_BACKEND = 'accounts.auth_backends.ZentralBackend'
ENROLL = 'azd_santa_enrollment_v1'
PROOF = 'azd_santa_mfa_v1'
SEED = 'azd_santa_factor_seed_v1'
SETUP = 'accounts:add_totp'
VERIFY = {'accounts:verify_totp', 'accounts:verify_webauthn'}
DELETE = {'accounts:delete_totp', 'accounts:delete_webauthn_device'}
ENROLL_SECONDS = 600
CHALLENGE_SECONDS = 300
PROOF_SECONDS = 8 * 3600
OIDC_FLOW = 'azd_santa_entra_flow_v1'
OIDC_PROOF = 'azd_santa_entra_proof_v1'
OIDC_ROLE = 'Santa.Operator'
OIDC_CALLBACK = '/accounts/entra/callback/'
OIDC_FLOW_SECONDS = 300
OIDC_SESSION_SECONDS = 3600

STORE_MARKER = 'security-store-instance-v1'
STORE_SETTINGS = {'appendonly': 'yes', 'appendfsync': 'always',
                  'aof-load-truncated': 'no', 'maxmemory-policy': 'noeviction',
                  'no-appendfsync-on-rewrite': 'no'}
STORE_GUARD = '''
local marker = redis.call('GET', KEYS[1])
if not marker then return redis.error_reply('SECURITY_STORE_UNAVAILABLE') end
local id, ready = string.match(marker, '^([0-9a-f]+):(%d+)$')
if id ~= ARGV[1] or not ready or tonumber(ready) > tonumber(redis.call('TIME')[1]) then
    return redis.error_reply('SECURITY_STORE_UNAVAILABLE')
end
'''


def install_policy(namespace):
    """Run while settings are loading; do not import any Django models here."""
    from urllib.parse import urlsplit, urlunsplit
    store_id = os.environ.get('AZD_SANTA_SECURITY_STORE_ID', '')
    if not re.fullmatch(r'[0-9a-f]{64}', store_id):
        raise ImproperlyConfigured('Configure the private security-store identity before startup')
    origin = namespace.get('django_zentral_settings', {}).get('AZD_SANTA_HTTPS_ORIGIN')
    if origin is not None:
        if (type(origin) is not str or not re.fullmatch(
                r'https://santa-[a-f0-9]{16}-[a-z0-9-]{2,32}-vm\.[a-z0-9]{2,32}\.cloudapp\.azure\.com', origin)
                or namespace.get('ALLOWED_HOSTS') != ['localhost', '127.0.0.1', origin.removeprefix('https://')]
                or list(namespace.get('CSRF_TRUSTED_ORIGINS', ())) != [origin]):
            raise ImproperlyConfigured('Selected fresh HTTPS origin differs from host/CSRF settings')
        # Backend remains loopback-published only. The selected host edge must
        # replace this header; arbitrary forwarded host/client identity is ignored.
        namespace['SECURE_PROXY_SSL_HEADER'] = ('HTTP_X_FORWARDED_PROTO', 'https')
        namespace['USE_X_FORWARDED_HOST'] = False
        namespace['SESSION_COOKIE_SECURE'] = namespace['CSRF_COOKIE_SECURE'] = True
    _entra_settings(origin, namespace)
    namespace['AZD_SANTA_SECURITY_STORE_ID'] = store_id
    cache = namespace.get('CACHES', {}).get('default', {})
    location = cache.get('LOCATION')
    if not isinstance(location, str) or urlsplit(location).scheme not in ('redis', 'rediss'):
        raise ImproperlyConfigured('Operator MFA requires the shared Redis cache')
    url = urlsplit(location)
    namespace['CACHES']['azd_santa_security'] = {
        'BACKEND': 'django_redis.cache.RedisCache',
        'LOCATION': urlunsplit((url.scheme, url.netloc, '/2', url.query, url.fragment)),
        'KEY_PREFIX': 'azd-santa-security-v1',
        'OPTIONS': {'CLIENT_CLASS': 'django_redis.client.DefaultClient', 'IGNORE_EXCEPTIONS': False,
                    'SOCKET_CONNECT_TIMEOUT': 2, 'SOCKET_TIMEOUT': 2},
    }
    chain = namespace['MIDDLEWARE']
    chain.insert(chain.index('realms.middlewares.realm_session_middleware') + 1,
                 'azd_santa_operator.RequireOperatorMFA')
    chain.insert(0, 'azd_santa_admission.Admission')


def _digest(value):
    return salted_hmac('azd-santa.operator-mfa-v1', json.dumps(value, sort_keys=True)).hexdigest()


def _material(device):
    if device.TYPE == 'TOTP':
        value = [device.TYPE, device.pk, device.secret]
    else:
        value = [device.TYPE, device.pk, device.key_handle, bytes(device.public_key).hex(), device.rp_id]
    return _digest(value)


def _factors(user):
    devices = list(user.usertotp_set.all()) + list(user.userwebauthn_set.all())
    return sorted(_material(device) for device in devices)


def _local(user, request=None):
    return (user.is_authenticated and user.is_active and not user.is_remote
            and not user.is_service_account and user.has_usable_password()
            and (request is None or request.session.get('_auth_user_backend') == LOCAL_BACKEND))


def _stamp(user):
    return {'user': str(user.pk), 'auth': user.get_session_auth_hash()}


def _fresh(record, user, ttl):
    if not isinstance(record, dict) or any(record.get(k) != v for k, v in _stamp(user).items()):
        return False
    issued = record.get('issued')
    return type(issued) in (int, float) and 0 <= time.time() - issued <= ttl


def _proof(request, user, factors):
    proof = request.session.get(PROOF)
    return (bool(factors) and _fresh(proof, user, PROOF_SECONDS)
            and request.session.get('mfa_authenticated') is True
            and constant_time_compare(str(proof.get('factors')), _digest(factors)))


def begin_enrollment(request, user):
    if not _local(user, request) or _factors(user):
        logout(request)
        raise PermissionDenied('Fresh local password authentication is required')
    for key in (PROOF, SEED, 'mfa_authenticated', 'verification_token', 'webauthn_challenge'):
        request.session.pop(key, None)
    request.session[ENROLL] = dict(_stamp(user), issued=time.time())


def enrollment_seed(session, user):
    factors = _factors(user)
    proof = session.get(PROOF)
    valid_proof = (factors and _fresh(proof, user, PROOF_SECONDS)
                   and constant_time_compare(str(proof.get('factors')), _digest(factors)))
    if not _local(user) or not (valid_proof or (not factors and _fresh(session.get(ENROLL), user, ENROLL_SECONDS))):
        raise PermissionDenied('Restart verification setup after signing in')
    seed = session.get(SEED)
    if not _fresh(seed, user, ENROLL_SECONDS):
        seed = dict(_stamp(user), issued=time.time(), value=pyotp.random_base32())
        session[SEED] = seed
    return seed['value']


def check_seed(session, user, submitted):
    return isinstance(submitted, str) and constant_time_compare(enrollment_seed(session, user), submitted)


def _security_client():
    cache = caches['azd_santa_security']
    client = cache.client.get_client(write=True)
    config = client.config_get(*STORE_SETTINGS)
    config = {(k.decode() if isinstance(k, bytes) else k):
              (v.decode() if isinstance(v, bytes) else v) for k, v in config.items()}
    state = client.info('persistence')
    if any(config.get(key) != value for key, value in STORE_SETTINGS.items()) or state.get('aof_last_write_status') != 'ok':
        raise ImproperlyConfigured('Security-store persistence is not ready')
    return cache, client


def _expected_store_id():
    from django.conf import settings
    return settings.AZD_SANTA_SECURITY_STORE_ID


def _store_operation(script, key=None, *arguments):
    cache, client = _security_client()
    keys = [cache.make_key(STORE_MARKER)]
    if key is not None:
        keys.append(cache.make_key(key))
    # Marker check and mutation share one Redis operation: replacement between
    # a separate GET and SET must never admit a claim into an empty store.
    return client.eval(STORE_GUARD + script, len(keys), *keys,
                       _expected_store_id(), *arguments)


def check_security_store():
    _store_operation('return 1')


def _cache_add(key, value, seconds):
    if value is not True:
        raise ValueError('Security claims must be boolean')
    return bool(_store_operation(
        "if redis.call('SET', KEYS[2], '1', 'NX', 'EX', ARGV[2]) then return 1 else return 0 end", key, seconds))


def _budget(key, maximum, seconds=CHALLENGE_SECONDS):
    count = _store_operation('''
local count = redis.call('GET', KEYS[2])
if not count then redis.call('SET', KEYS[2], '1', 'EX', ARGV[2]); return 1 end
if not string.match(count, '^%d+$') or tonumber(count) < 1 then
    return redis.error_reply('SECURITY_STORE_UNAVAILABLE')
end
if tonumber(count) >= tonumber(ARGV[3]) then return tonumber(ARGV[3]) + 1 end
return redis.call('INCR', KEYS[2])
''', key, seconds, maximum)
    return count <= maximum


def _fresh_authority_empty():
    from zentral.contrib.inventory.models import EnrollmentSecret
    return not get_user_model().objects.exists() and not EnrollmentSecret.objects.exists()


def initialize_security_store(mode, *, confirm_quiesced=False):
    """Privileged explicit setup; never called by middleware or normal startup."""
    if mode == 'fresh':
        if not _fresh_authority_empty():
            raise ImproperlyConfigured('Fresh initialization requires a new database without accounts or enrollment credentials')
    elif mode != 'migrate' or not confirm_quiesced:
        raise ImproperlyConfigured('Migration requires explicit quiescence confirmation')
    cache, client = _security_client()
    delay = CHALLENGE_SECONDS + 60 if mode == 'migrate' else 0
    if mode == 'fresh':
        from azd_santa_admission import initialize_fresh
        result = initialize_fresh(cache, client, _expected_store_id(), delay, STORE_MARKER)
    else:
        result = client.eval('''
if redis.call('EXISTS', KEYS[1]) ~= 0 then return 0 end
local ready = tonumber(redis.call('TIME')[1]) + tonumber(ARGV[2])
redis.call('SET', KEYS[1], ARGV[1] .. ':' .. tostring(ready))
return 1
''', 1, cache.make_key(STORE_MARKER), _expected_store_id(), delay)
    if result != 1:
        raise ImproperlyConfigured('Security-store marker already exists; inspect configuration and state instead of reinitializing')


def security_store_command_class():
    from django.core.management.base import BaseCommand, CommandError

    class Command(BaseCommand):
        help = 'Explicit private security-store initialization/check; never runs automatically.'

        def add_arguments(self, parser):
            parser.add_argument('mode', choices=('fresh', 'migrate', 'check'))
            parser.add_argument('--confirm-quiesced', action='store_true',
                                help='Confirm old application processes are stopped; migration enforces an additional six-minute admission hold')

        def handle(self, *args, **options):
            try:
                if options['mode'] == 'check':
                    check_security_store()
                else:
                    initialize_security_store(options['mode'], confirm_quiesced=options['confirm_quiesced'])
            except Exception:
                raise CommandError('Security store is not admitted; inspect private persistence/configuration state. No marker was silently repaired.') from None
            self.stdout.write('Security-store operation completed; migration hold may still block authentication.')

    return Command


def challenge_nonce():
    return secrets.token_urlsafe(32)


class VerificationStoreUnavailable(Exception):
    """A guarded local verification operation failed."""


def _claim_verification(key, seconds):
    try:
        return _cache_add(key, True, seconds)
    except Exception:
        raise VerificationStoreUnavailable from None


def _verification_unavailable(request):
    logout(request)
    return HttpResponse('Verification is temporarily unavailable. Try again later.', status=503)


def prepare_mfa(request, user, device, code=None, *, verification_token):
    """Accept the factor before Django emits its successful-login signal."""
    fresh_user = get_user_model().objects.get(pk=user.pk)
    if (not _local(fresh_user) or device is None
            or getattr(user, 'backend', None) != LOCAL_BACKEND):
        logout(request)
        raise PermissionDenied('Sign in again')
    factors = _factors(fresh_user)
    material = _material(device)
    if material not in factors:
        logout(request)
        raise PermissionDenied('Verification method changed; sign in again')
    # The pre-authentication session may already have been loaded by another
    # request. Claim a signed random challenge, not the rotated session key or a
    # WebAuthn signature counter (some authenticators always report zero).
    try:
        from django.conf import settings
        data = signing.loads(verification_token, salt='zentral_verify_token',
                             key=settings.SECRET_KEY, max_age=CHALLENGE_SECONDS)
        nonce = data.get('azd_nonce')
        valid = (data.get('user_id') == user.pk and data.get('auth_backend') == LOCAL_BACKEND
                 and data.get('azd_auth_hash') == fresh_user.get_session_auth_hash()
                 and isinstance(nonce, str) and re.fullmatch(r'[A-Za-z0-9_-]{43}', nonce))
    except Exception:
        valid = False
    if not valid or not _claim_verification('challenge-used:' + _digest(verification_token), CHALLENGE_SECONDS + 60):
        logout(request)
        raise PermissionDenied('Verification expired or was already used; sign in again')
    if device.TYPE == 'TOTP':
        # Original verification already succeeded. Find that exact timestep,
        # allowing a boundary crossing during form processing, then claim once.
        counter = int(time.time()) // 30
        matched = next((c for c in (counter, counter - 1)
                        if isinstance(code, str) and constant_time_compare(pyotp.TOTP(device.secret).at(c * 30), code)), None)
        accepted = matched is not None and _claim_verification('totp-used:' + material + ':' + str(matched), 120)
        if not accepted:
            logout(request)
            raise PermissionDenied('Use a new verification code and sign in again')
    return fresh_user, dict(_stamp(fresh_user), issued=time.time(), factors=_digest(factors))


def complete_mfa(request, proof):
    """Attach the accepted request-local proof after Django rotates the session."""
    request.session[PROOF] = proof
    request.session['mfa_authenticated'] = True
    for key in (ENROLL, SEED, 'verification_token', 'webauthn_challenge'):
        request.session.pop(key, None)


def _login(request):
    logout(request)
    return HttpResponseRedirect(reverse('login'))


def _challenge(request):
    try:
        from django.conf import settings
        data = signing.loads(request.session['verification_token'], salt='zentral_verify_token',
                             key=settings.SECRET_KEY, max_age=CHALLENGE_SECONDS)
        user = get_user_model().objects.get(pk=data['user_id'])
        if (not _local(user) or data.get('auth_backend') != LOCAL_BACKEND
                or not isinstance(data.get('azd_nonce'), str)
                or not re.fullmatch(r'[A-Za-z0-9_-]{43}', data['azd_nonce'])
                or not constant_time_compare(data.get('azd_auth_hash', ''), user.get_session_auth_hash()) or not _factors(user)):
            return _login(request)
    except (KeyError, TypeError, ValueError, signing.BadSignature, get_user_model().DoesNotExist):
        return _login(request)
    if request.method == 'POST':
        try:
            allowed = _budget('verify:' + str(user.pk), 5)
        except Exception:
            return _verification_unavailable(request)
        if not allowed:
            return HttpResponse('Too many verification attempts. Try again later.', status=429)
    return None


def _entra_settings(origin, namespace):
    from hashlib import sha256

    keys = ('TENANT_ID', 'CLIENT_ID', 'OPERATOR_OBJECT_ID', 'CLIENT_SECRET_SHA256')
    values = [os.environ.get('AZD_SANTA_ENTRA_' + key, '') for key in keys]
    admin_group = os.environ.get('AZD_SANTA_ENTRA_ADMIN_GROUP_ID')
    if not any(values) and admin_group is None:
        return
    tenant, client, operator, digest = values
    guid = r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}'
    if (not origin or not all(re.fullmatch(guid, value) for value in values[:3])
            or (admin_group is not None and (not re.fullmatch(guid, admin_group) or not int(admin_group.replace('-', ''), 16)))
            or not re.fullmatch(r'[a-f0-9]{64}', digest) or namespace.get('SESSION_COOKIE_SAMESITE', 'Lax') != 'Lax'
            or namespace.get('SESSION_ENGINE', 'django.contrib.sessions.backends.db')
            != 'django.contrib.sessions.backends.db'):
        raise ImproperlyConfigured('Entra sign-in requires a selected HTTPS origin, server sessions and complete tenant configuration')
    try:
        fd = os.open('/zentral-eval-conf/entra-secret', os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as stream:
            raw = stream.read(513)
    except OSError as error:
        raise ImproperlyConfigured('Bound Entra client credential is unavailable') from error
    if not re.fullmatch(rb'(?:[A-Za-z0-9_.~-]{1,512}|/subscriptions/[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}/resourceGroups/rg-azd-santa-vm-[a-z0-9][a-z0-9-]{1,31}/providers/Microsoft\.ManagedIdentity/userAssignedIdentities/id-santa-operator)', raw) or sha256(raw).hexdigest() != digest:
        raise ImproperlyConfigured('Bound Entra client credential differs')
    secret = raw.decode('ascii')
    authority = 'https://login.microsoftonline.com/' + tenant
    namespace['AZD_SANTA_ENTRA'] = dict(
        tenant=tenant, client=client, operator=operator, secret=secret,
        authority=authority, issuer=authority + '/v2.0', origin=origin,
    )
    if admin_group:
        namespace['AZD_SANTA_ENTRA']['admin_group'] = admin_group


def _entra_start(request, config):
    from oauthlib.oauth2 import WebApplicationClient

    client = WebApplicationClient(config['client'])
    verifier = client.create_code_verifier(64)
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    request.session[OIDC_FLOW] = {
        'state': state, 'nonce': nonce, 'verifier': verifier, 'issued': time.time(),
    }
    return HttpResponseRedirect(client.prepare_request_uri(
        config['authority'] + '/oauth2/v2.0/authorize',
        redirect_uri=config['origin'] + OIDC_CALLBACK, scope=['openid', 'profile'],
        state=state, nonce=nonce, response_mode='query', prompt='login',
        code_challenge=client.create_code_challenge(verifier, 'S256'),
        code_challenge_method='S256',
    ))


def _entra_client_auth(credential):
    if not credential.startswith('/subscriptions/'):
        return {'client_secret': credential}
    # The selector comes from the verified deployment file. Never use browser
    # input, follow redirects, or forward IMDS requests through a proxy.
    import requests
    with requests.Session() as session:
        session.trust_env = False
        with session.get('http://169.254.169.254/metadata/identity/oauth2/token',
                         headers={'Metadata': 'true'}, timeout=5, allow_redirects=False,
                         params={'api-version': '2018-02-01', 'mi_res_id': credential,
                                 'resource': 'api://AzureADTokenExchange'}) as response:
            if response.status_code != 200:
                raise ValueError('Managed identity unavailable')
            assertion = response.json().get('access_token')
    if not isinstance(assertion, str) or not assertion or len(assertion) > 16384:
        raise ValueError('Managed identity unavailable')
    return {'client_assertion_type': 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion': assertion}


def _entra_exchange(config, code, flow):
    from urllib.parse import urlsplit

    import jwt
    import requests
    from oauthlib.oauth2 import WebApplicationClient

    def request_json(method, url, **kwargs):
        with requests.request(method, url, timeout=5, allow_redirects=False, **kwargs) as response:
            if response.status_code != 200:
                raise ValueError('Entra request failed')
            return response.json()

    metadata = request_json('GET', config['issuer'] + '/.well-known/openid-configuration')
    endpoint = config['authority'] + '/oauth2/v2.0/token'
    jwks = urlsplit(metadata['jwks_uri'])
    if (metadata['issuer'] != config['issuer'] or metadata['token_endpoint'] != endpoint
            or jwks.scheme != 'https' or jwks.netloc != 'login.microsoftonline.com'
            or jwks.query or jwks.fragment
            or jwks.path not in ('/common/discovery/v2.0/keys', '/' + config['tenant'] + '/discovery/v2.0/keys')):
        raise ValueError('Unexpected Entra discovery metadata')

    client = WebApplicationClient(config['client'])
    body = client.prepare_request_body(
        code=code, redirect_uri=config['origin'] + OIDC_CALLBACK,
        code_verifier=flow['verifier'], **_entra_client_auth(config['secret']),
    )
    token = request_json('POST', endpoint, data=body,
                         headers={'Content-Type': 'application/x-www-form-urlencoded'})['id_token']
    kid = jwt.get_unverified_header(token)['kid']
    allowed_issuers = {config['issuer'], 'https://login.microsoftonline.com/{tenantid}/v2.0'}
    matching = [key for key in request_json('GET', metadata['jwks_uri'])['keys']
                if key.get('kid') == kid and key.get('issuer') in allowed_issuers
                and key.get('kty') == 'RSA' and key.get('use') == 'sig'
                and key.get('alg', 'RS256') == 'RS256']
    if len(matching) != 1:
        raise ValueError('Unknown Entra signing key')
    key = jwt.PyJWK.from_dict(matching[0], algorithm='RS256')
    return jwt.decode(token, key.key, algorithms=['RS256'], audience=config['client'],
                      issuer=config['issuer'], options={'strict_aud': True, 'enforce_minimum_key_length': True,
                      'require': ['iss', 'aud', 'exp', 'iat', 'nbf', 'sub', 'tid', 'oid', 'nonce', 'roles']})


def _entra_identity(config):
    return 'entra-' + config['tenant'] + '-' + config['operator']


READER_ROLE = 'Santa.ReadOnly'
READER_TARGETS = ('binary', 'certificate', 'teamid', 'cdhash', 'signingid')
READER_VIEWS = {'santa:' + view for view in (
    'index', 'configuration_list', 'configuration', 'configuration_rules',
    'configuration_scoped_client_modes', 'configuration_scoped_path_regexes',
    'targets', 'bundle', 'metabundle', *READER_TARGETS,
)} | {'santa:' + prefix + target + '_events' for target in READER_TARGETS for prefix in ('', 'fetch_')}


def _entra_role(config, claims):
    roles, groups, oid = claims.get('roles'), claims.get('groups'), claims.get('oid')
    if not isinstance(roles, list):
        return None
    if oid == config['operator']:
        return OIDC_ROLE if OIDC_ROLE in roles else None
    admin = config.get('admin_group')
    if (not admin or not isinstance(groups, list) or not groups or not isinstance(oid, str)
            or not re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', oid)
            or not int(oid.replace('-', ''), 16)):
        return None
    if admin in groups and OIDC_ROLE in roles:
        return OIDC_ROLE
    # Only the two-role app issues this value. Entra assigns it to a group
    # that can be created after the VM was installed.
    if (roles == [READER_ROLE] and len(groups) == 1 and groups[0] != admin
            and isinstance(groups[0], str) and re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', groups[0])
            and int(groups[0].replace('-', ''), 16)):
        return READER_ROLE
    return None


def _entra_claims(config, claims, nonce):
    return (claims.get('tid') == config['tenant'] and _entra_role(config, claims) is not None
            and claims.get('ver') == '2.0' and isinstance(claims.get('sub'), str) and bool(claims['sub'])
            and isinstance(claims.get('nonce'), str) and constant_time_compare(claims['nonce'], nonce))


def _reader_access(user, config):
    # The callback transaction also protects the one supported upgrade
    # from the original, unchanged managed reader policy.
    from accounts.models import Policy, ProvisionedRole
    from django.contrib.auth.models import Group

    uid = 'azd-santa-reader-' + config['client']
    name = 'Santa Read Only (' + config['client'] + ')'
    role = ProvisionedRole.objects.filter(provisioning_uid=uid).first()
    if role is None:
        group = Group.objects.create(name=name)
        ProvisionedRole.objects.create(group=group, provisioning_uid=uid)
    else:
        group = role.group

    def permit(actions):
        values = ', '.join(f'Santa::Action::"{action}"' for action in actions)
        return f'permit (principal in Role::"{group.pk}", action in [{values}], resource);'

    original = ('NOOP', 'viewConfiguration', 'viewRule', 'viewRuleSet', 'viewTarget')
    # Zentral checks each scoped row separately from the configuration page.
    source = permit(original + ('viewScopedClientMode', 'viewScopedPathRegex'))
    policy = Policy.objects.filter(provisioning_uid=uid).select_for_update().first()
    if policy is None and role is None:
        policy = Policy(name=name, provisioning_uid=uid, source=source)
        policy.full_clean()
        policy.save()
    else:
        from accounts.models import format_policies
        if (not policy or not role or group.name != name or policy.name != name or not policy.is_active
                or policy.type != Policy.Type.CEDAR):
            raise RuntimeError('Check the provisioned Santa reader policy')
        if policy.source == format_policies(permit(original)):
            policy.source = source
            policy.full_clean()
            policy.save(update_fields=['source', 'updated_at'])
        elif policy.source != format_policies(source):
            raise RuntimeError('Check the provisioned Santa reader policy')
    if user.groups.exclude(pk=group.pk).exists():
        raise RuntimeError('Unexpected additional reader roles')
    user.groups.add(group)


def _entra_user(user, config, reader=False):
    return (user.is_authenticated and user.is_active and user.is_superuser == (not reader) and user.is_remote
            and not user.is_service_account and not user.has_usable_password()
            and user.username == _entra_identity(config)
            and user.email == _entra_identity(config) + '@example.invalid')


def _entra_callback(request, config):
    import jwt
    import requests
    from django.contrib.auth import login
    from oauthlib.oauth2 import OAuth2Error

    denied = HttpResponse('Entra operator sign-in was denied.', status=403)
    flow = request.session.pop(OIDC_FLOW, None)
    query = request.GET
    # Zentral sign-in events use the full request path. Strip the callback secrets
    # before emitting an event or handing the request to other middleware.
    request.META['QUERY_STRING'] = ''
    request.GET = QueryDict()
    states = query.getlist('state')
    if (request.user.is_authenticated or not flow or len(states) != 1
            or not constant_time_compare(states[0], flow['state'])
            or not 0 <= time.time() - flow['issued'] < OIDC_FLOW_SECONDS):
        return denied
    codes = query.getlist('code')
    if 'error' in query or len(codes) != 1 or not 0 < len(codes[0]) <= 8192:
        return denied
    try:
        if not _cache_add('entra-code:' + _digest(flow['state']), True, OIDC_FLOW_SECONDS):
            return denied
    except Exception:
        return HttpResponse('Sign-in is temporarily unavailable. Try again later.', status=503)
    try:
        claims = _entra_exchange(config, codes[0], flow)
        if not _entra_claims(config, claims, flow['nonce']):
            return denied
    except (requests.RequestException, jwt.PyJWTError, OAuth2Error, KeyError, TypeError, ValueError):
        return denied

    # Each dashboard administrator gets a distinct remote account. Only the
    # original operator can leave proof for the enrollment command.
    operator = claims['oid'] == config['operator']
    identity = dict(config, operator=claims['oid'])
    reader = _entra_role(config, claims) == READER_ROLE
    username = _entra_identity(identity)
    anonymous = request.user
    try:
        # A persisted human account closes local bootstrap. Keep the account,
        # last_login and DB session provisional until Redis confirms evidence.
        with transaction.atomic():
            user, _ = get_user_model().objects.get_or_create(username=username, defaults={
                'email': username + '@example.invalid', 'is_remote': True, 'is_superuser': not reader,
            })
            expiry = min(int(claims['exp']), int(time.time()) + OIDC_SESSION_SECONDS)
            remaining = expiry - int(time.time())
            if not operator and _entra_user(user, identity, not reader):
                # Role changes invalidate previous sessions. Lock and recheck
                # the managed account before changing its privilege level.
                user = get_user_model().objects.select_for_update().get(pk=user.pk)
                if not _entra_user(user, identity, not reader):
                    raise RuntimeError('Remote account changed')
                user.is_superuser = not reader
                user.set_unusable_password()
                user.save(update_fields=['is_superuser', 'password'])
            if remaining <= 0 or not _entra_user(user, identity, reader):
                transaction.set_rollback(True)
                return denied
            if reader:
                _reader_access(user, config)
            previous_login = user.last_login
            stamp = _stamp(user)
            request.session.flush()
            login(request, user, backend=LOCAL_BACKEND)
            # Zentral regenerates the unusable password in memory on save.
            # Only last_login should have changed in the database.
            signal_login = user.last_login
            user.refresh_from_db()
            if (signal_login is None or signal_login == previous_login or user.last_login != signal_login
                    or not _entra_user(user, identity, reader) or _stamp(user) != stamp):
                raise RuntimeError('Entra login update was not confirmed')
            request.session[OIDC_PROOF] = dict(stamp, expires=expiry, client=config['client'],
                                              origin=config['origin'], oid=claims['oid'], reader=reader,
                                              admin_group=None if operator else config['admin_group'])
            request.session.set_expiry(remaining)
            request.session.save()
            if operator and not _store_operation("return redis.call('SET', KEYS[2], '1', 'EX', ARGV[2])",
                                                 _entra_evidence_key(user, config), remaining):
                raise RuntimeError('Entra enrollment evidence was not confirmed')
    except Exception:
        request.user = anonymous
        request.session.flush()
        return HttpResponse('Sign-in is temporarily unavailable. Try again later.', status=503)
    return HttpResponseRedirect(reverse('santa:index') if reader else '/')


def _entra_evidence_key(user, config):
    # A Redis write can outlive a DB rollback. Enrollment reads the committed
    # login timestamp. The pinned runtime stores naive timestamps in UTC.
    login = user.last_login
    if login.tzinfo is None:
        login = login.replace(tzinfo=timezone.utc)
    generation = login.astimezone(timezone.utc).isoformat(timespec='microseconds')
    return 'entra-operator:' + _digest([_stamp(user), generation, config['issuer'], config['client'], config['origin']])


def entra_enrollment_evidence(user, origin):
    from django.conf import settings

    config = getattr(settings, 'AZD_SANTA_ENTRA', None)
    return (config and config['origin'] == origin and _entra_user(user, config)
            and user.last_login is not None
            and bool(_store_operation("return redis.call('EXISTS', KEYS[2])", _entra_evidence_key(user, config))))


def _entra_origin(request, config):
    return request.is_secure() and request.get_host() == config['origin'].removeprefix('https://')


def _entra_session(request, config):
    proof = request.session.get(OIDC_PROOF)
    if not config or not isinstance(proof, dict):
        return False
    oid = proof.get('oid', config['operator'])
    reader = proof.get('reader', False)
    if reader and oid == config['operator']:
        return False
    if oid != config['operator'] and (not config.get('admin_group') or proof.get('admin_group') != config['admin_group']):
        return False
    return (_entra_origin(request, config) and isinstance(oid, str)
            and _entra_user(request.user, dict(config, operator=oid), reader)
            and request.session.get('_auth_user_backend') == LOCAL_BACKEND
            and proof.get('client') == config['client'] and proof.get('origin') == config['origin']
            and time.time() < proof.get('expires', 0)
            and all(proof.get(key) == value for key, value in _stamp(request.user).items()))


class RequireOperatorMFA:
    def process_exception(self, request, exception):
        # Let the verification view unwind its transaction before clearing the session.
        if isinstance(exception, VerificationStoreUnavailable):
            return _verification_unavailable(request)

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        try:
            match = resolve(request.path_info, urlconf=getattr(request, 'urlconf', None))
            name = match.view_name
        except Resolver404:
            name = None
        from django.conf import settings

        config = getattr(settings, 'AZD_SANTA_ENTRA', None)
        entra_start = (config and name == 'login' and request.method == 'GET'
                       and not request.user.is_authenticated and request.GET.get('recovery') != '1'
                       and _entra_origin(request, config))
        entra_callback = config and request.path_info == OIDC_CALLBACK
        if name != 'logout' and (request.user.is_authenticated or entra_start or entra_callback
                                 or (name == 'login' and request.method == 'POST') or name in VERIFY):
            try:
                check_security_store()
            except Exception:
                return HttpResponse('Sign-in is temporarily unavailable. Try again later.', status=503)
        if entra_start or entra_callback:
            if not _entra_origin(request, config) or request.method != 'GET':
                return HttpResponse('Entra sign-in requires the selected HTTPS endpoint.', status=403)
            response = _entra_callback(request, config) if entra_callback else _entra_start(request, config)
            response['Referrer-Policy'] = 'no-referrer'
            response['Cache-Control'] = 'no-store'
            return response
        if name and name.startswith('realms_public:'):
            return HttpResponse('Use the local operator sign-in for this deployment.', status=403)
        if not request.user.is_authenticated:
            if name in VERIFY:
                rejected = _challenge(request)
                if rejected is not None:
                    return rejected
            elif name == 'login' and request.method == 'POST':
                identity = str(request.POST.get('username', '')).strip().lower()[:256]
                try:
                    allowed = _budget('password:' + _digest(identity), 10)
                except Exception:
                    return HttpResponse('Sign-in is temporarily unavailable. Try again later.', status=503)
                if not allowed:
                    return HttpResponse('Too many sign-in attempts. Try again later.', status=429)
            return self.get_response(request)
        if _entra_session(request, config):
            if request.session[OIDC_PROOF].get('reader') and name != 'logout':
                if request.method not in ('GET', 'HEAD'):
                    return HttpResponse('Read-only access.', status=403)
                if request.path_info == '/' or name == 'login':
                    return HttpResponseRedirect(reverse('santa:index'))
                if name not in READER_VIEWS:
                    return HttpResponse('Read-only access is limited to Santa.', status=403)
            if name in DELETE | VERIFY | {SETUP, 'accounts:register_webauthn_device', 'password_change'}:
                return HttpResponse('Manage your sign-in methods in Entra.', status=403)
            return self._operator_response(request, match if name else None, name)
        if not _local(request.user, request):
            if name == 'logout' and OIDC_PROOF in request.session:
                return self.get_response(request)
            logout(request)
            return HttpResponse('A verified operator session is required.', status=403)
        if name == 'logout':
            return self.get_response(request)
        locked = name in DELETE | {SETUP, 'accounts:register_webauthn_device'} and request.method == 'POST'
        with transaction.atomic() if locked else nullcontext():
            if locked:
                request.user = get_user_model().objects.select_for_update().get(pk=request.user.pk)
            user = request.user
            factors = _factors(user)
            verified = _proof(request, user, factors)
            enrolling = not factors and _fresh(request.session.get(ENROLL), user, ENROLL_SECONDS)
            if not verified:
                if not enrolling:
                    return _login(request)
                if name != SETUP:
                    return HttpResponseRedirect(reverse(SETUP))
            if name in DELETE and request.method == 'POST' and len(factors) <= 1:
                return HttpResponse('Add another verification method before removing this one.', status=403)
            response = self._operator_response(request, match if name else None, name)
            if name == SETUP or (name in DELETE | {'accounts:register_webauthn_device'} and request.method == 'POST'):
                after = _factors(user)
                if response.status_code in (200, 201, 302) and after != factors:
                    request.session.pop(SEED, None)
                if enrolling and after:
                    return _login(request)
                if verified and after != factors:
                    # This session authorized the change. Other sessions keep
                    # their old fingerprint and must authenticate again.
                    request.session[PROOF] = dict(request.session[PROOF], factors=_digest(after))
            return response

    def _operator_response(self, request, match, name):
        if name in {'accounts:create_user_api_token', 'accounts:update_user_api_token',
                    'accounts:create_oidc_api_token_issuer', 'accounts:update_oidc_api_token_issuer'}:
            target = get_user_model().objects.filter(pk=match.kwargs.get('user_pk')).first()
            if target is not None and not target.is_service_account:
                return HttpResponse('Use an automation service account for API access.', status=403)
        return self.get_response(request)

    def process_template_response(self, request, response):
        if getattr(response, 'template_name', None) == 'registration/login.html':
            response.context_data['login_realms'] = []
        context = getattr(response, 'context_data', None)
        if context and 'tokens' in context:
            target = context.get('object', request.user)
            if isinstance(target, get_user_model()) and not target.is_service_account:
                context['can_add_token'] = False
                context['can_manage_oidc_api_token_issuers'] = False
        return response
