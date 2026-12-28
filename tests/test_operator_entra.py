"""Offline Entra browser contract with synthetic UUIDs and an ephemeral signer."""
import base64
from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

import django
from django.conf import settings

if not settings.configured:
    settings.configure(SECRET_KEY='synthetic-entra-fixture', INSTALLED_APPS=[
        'django.contrib.auth', 'django.contrib.contenttypes', 'django.contrib.sessions',
    ], DATABASES={'default': {'ENGINE': 'django.db.backends.sqlite3', 'NAME': ':memory:'}},
       LOGOUT_REDIRECT_URL='/signed-out/', ROOT_URLCONF=__name__)
    django.setup()

from cryptography.hazmat.primitives.asymmetric import rsa
from django.contrib.auth import HASH_SESSION_KEY, get_user_model
from django.contrib.auth.models import AnonymousUser
from django.contrib.auth.views import LogoutView
from django.core.exceptions import ImproperlyConfigured
from django.db import DatabaseError, connection
from django.http import HttpResponse
from django.test import RequestFactory, SimpleTestCase, override_settings
from django.urls import path
import jwt

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'experiments/server'))
import operator_mfa as policy


urlpatterns = [
    path('accounts/login/', lambda request: HttpResponse(), name='login'),
    path('accounts/logout/', LogoutView.as_view(), name='logout'),
    path('santa/sync/<path:rest>', lambda request, rest: HttpResponse(), name='sync'),
]
ORIGIN = 'https://santa-0123456789abcdef-test-vm.eastus.cloudapp.azure.com'
TENANT = '11111111-1111-4111-8111-111111111111'
CLIENT = '22222222-2222-4222-8222-222222222222'
OPERATOR = '33333333-3333-4333-8333-333333333333'
AUTHORITY = 'https://login.microsoftonline.com/' + TENANT
CONFIG = dict(tenant=TENANT, client=CLIENT, operator=OPERATOR, secret='synthetic',
              authority=AUTHORITY, issuer=AUTHORITY + '/v2.0', origin=ORIGIN)
JWKS = 'https://login.microsoftonline.com/common/discovery/v2.0/keys'


class Session(dict):
    def flush(self):
        self.clear()

    def cycle_key(self):
        pass

    def save(self):
        pass

    def set_expiry(self, seconds):
        self.seconds = seconds


class Entra(SimpleTestCase):
    databases = {'default'}

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def setUp(self):
        self.factory = RequestFactory(HTTP_HOST=ORIGIN.removeprefix('https://'))
        self.session = Session()
        username = f'entra-{TENANT}-{OPERATOR}'
        self.user = SimpleNamespace(pk=1, username=username, email=username + '@example.invalid',
                                    is_authenticated=True, is_active=True, is_superuser=True,
                                    is_remote=True, is_service_account=False, has_usable_password=lambda: False,
                                    get_session_auth_hash=lambda: 'synthetic-hash', last_login=True)

    def request(self, route, data=None, *, method='GET', user=None, secure=True, **headers):
        request = getattr(self.factory, method.lower())(route, data=data, secure=secure, **headers)
        request.session = self.session
        request.user = AnonymousUser() if user is None else user
        return request

    def start(self):
        response = policy._entra_start(self.request('/accounts/login/'), CONFIG)
        params = parse_qs(urlsplit(response.url).query)
        flow = self.session[policy.OIDC_FLOW]
        self.assertEqual(params['state'], [flow['state']])
        self.assertEqual(params['nonce'], [flow['nonce']])
        self.assertEqual(params['code_challenge_method'], ['S256'])
        challenge = base64.urlsafe_b64encode(sha256(flow['verifier'].encode()).digest()).rstrip(b'=')
        self.assertEqual(params['code_challenge'], [challenge.decode()])
        self.assertEqual(params['redirect_uri'], [ORIGIN + policy.OIDC_CALLBACK])
        self.assertEqual(params['scope'], ['openid profile'])
        return flow

    def token(self, flow, **changes):
        now = int(time.time())
        claims = dict(iss=CONFIG['issuer'], aud=CLIENT, tid=TENANT, oid=OPERATOR, sub='synthetic',
                      ver='2.0', nonce=flow['nonce'], roles=['Santa.Operator'],
                      exp=now + 120, nbf=now - 1, iat=now - 1)
        claims.update(changes)
        return jwt.encode(claims, self.signer, algorithm='RS256', headers={'kid': 'fixture'})

    def response(self, flow, key_issuer=CONFIG['issuer'], **changes):
        metadata = {'issuer': CONFIG['issuer'], 'token_endpoint': AUTHORITY + '/oauth2/v2.0/token',
                    'jwks_uri': JWKS}
        public = jwt.algorithms.RSAAlgorithm.to_jwk(self.signer.public_key(), as_dict=True)
        public.update(kid='fixture', use='sig', alg='RS256', issuer=key_issuer)
        return [Mock(status_code=200, json=Mock(return_value=value)) for value in (
            metadata, {'id_token': self.token(flow, **changes)}, {'keys': [public]},
        )]

    def exchange(self, http, flow, **changes):
        responses = self.response(flow, **changes)
        http.side_effect = [MockContext(response) for response in responses]
        return policy._entra_exchange(CONFIG, 'synthetic-code', flow)

    def test_admin_needs_assigned_group_and_role_and_cannot_enroll(self):
        member = '44444444-4444-4444-8444-444444444444'
        group = '55555555-5555-4555-8555-555555555555'
        config = dict(CONFIG, admin_group=group)
        claims = dict(oid=member, tid=TENANT, sub='person', ver='2.0', nonce='x',
                      roles=['Santa.Operator'], groups=[group])
        self.assertFalse(policy._entra_claims(CONFIG, claims, 'x'))
        self.assertTrue(policy._entra_claims(config, claims, 'x'))
        for change in (dict(groups=None), dict(groups=[CLIENT]), dict(groups=group),
                       dict(roles=[]), dict(oid=None), dict(tid=CLIENT)):
            self.assertFalse(policy._entra_claims(config, dict(claims, **change), 'x'))
        User, _ = self.database()
        username = f'entra-{TENANT}-{member}'
        user = User.objects.create_user(username, username + '@example.invalid', is_superuser=True)
        user.is_remote, user.is_service_account = True, False
        with override_settings(AZD_SANTA_ENTRA=config, ALLOWED_HOSTS=[ORIGIN.split('/')[2]]), patch('requests.request') as http, \
                patch.object(policy, '_cache_add', return_value=True), patch.object(policy, 'get_user_model') as model, \
                patch.object(policy, '_store_operation') as store:
            flow = self.start()
            http.side_effect = [MockContext(r) for r in self.response(flow, oid=member, groups=[group])]
            model.return_value.objects.get_or_create.return_value = (user, True)
            request = self.request(policy.OIDC_CALLBACK, {'state': flow['state'], 'code': 'synthetic'})
            self.assertEqual(policy._entra_callback(request, config).status_code, 302)
            self.assertEqual(model.return_value.objects.get_or_create.call_args.kwargs['username'], username)
            self.assertTrue(policy._entra_session(self.request('/', user=user), config))
            self.assertFalse(policy._entra_session(self.request('/', user=user), CONFIG))
            self.assertFalse(policy.entra_enrollment_evidence(user, ORIGIN))
            store.assert_not_called()

    def test_read_only_login_allows_santa_views_and_no_writes_or_enrollment(self):
        member = '44444444-4444-4444-8444-444444444444'
        admin = '55555555-5555-4555-8555-555555555555'
        reader = '66666666-6666-4666-8666-666666666666'
        config = dict(CONFIG, admin_group=admin)
        claims = dict(oid=member, roles=['Santa.ReadOnly'], groups=[reader])
        for change in (dict(groups=[]), dict(groups=[admin]), dict(groups='bad'),
                       dict(roles=['Santa.Operator']), dict(roles=[])):
            self.assertIsNone(policy._entra_role(config, dict(claims, **change)))
        self.assertIsNone(policy._entra_role(CONFIG, claims))
        both = dict(claims, groups=[admin, reader], roles=['Santa.ReadOnly', 'Santa.Operator'])
        self.assertEqual(policy._entra_role(config, both), 'Santa.Operator')
        User, _ = self.database()
        username = f'entra-{TENANT}-{member}'
        user = User.objects.create_user(username, username + '@example.invalid')
        user.is_remote, user.is_service_account = True, False
        with (override_settings(AZD_SANTA_ENTRA=config, ALLOWED_HOSTS=[ORIGIN.split('/')[2]]),
              patch('requests.request') as http, patch.object(policy, '_cache_add', return_value=True),
              patch.object(policy, 'check_security_store'), patch.object(policy, '_store_operation') as store,
              patch.object(policy, 'get_user_model') as model, patch.object(policy, '_reader_access') as grant,
              patch.object(policy, 'reverse', return_value='/santa/'), patch.object(policy, 'resolve') as resolve):
            flow = self.start()
            http.side_effect = [MockContext(r) for r in self.response(flow, **claims)]
            model.return_value.objects.get_or_create.return_value = (user, True)
            request = self.request(policy.OIDC_CALLBACK, {'state': flow['state'], 'code': 'synthetic'})
            self.assertEqual(policy._entra_callback(request, config).url, '/santa/')
            grant.assert_called_once_with(user, config)
            self.assertFalse(model.return_value.objects.get_or_create.call_args.kwargs['defaults']['is_superuser'])
            self.assertFalse(policy.entra_enrollment_evidence(user, ORIGIN))
            store.assert_not_called()
            middleware = policy.RequireOperatorMFA(lambda req: HttpResponse('ok'))
            for view, method, status in (
                ('santa:configuration_rules', 'GET', 200), ('santa:binary_events', 'GET', 200),
                ('santa:configuration_rules', 'POST', 403), ('santa:create_configuration', 'GET', 403),
                ('accounts:create_user_api_token', 'POST', 403), ('santa:create_enrollment', 'GET', 403),
                ('santa:configuration', 'DELETE', 403), ('sync', 'GET', 403), ('logout', 'POST', 200)
            ):
                resolve.return_value.view_name = view
                self.assertEqual(middleware(self.request('/santa/', user=user, method=method)).status_code, status)
            user.is_superuser = True
            self.assertFalse(policy._entra_session(self.request('/', user=user), config))

    def test_reader_policy_is_limited_to_santa_views(self):
        models = Mock()
        models.ProvisionedRole.objects.filter.return_value.first.return_value = None
        models.Policy.objects.filter.return_value.select_for_update.return_value.first.return_value = None
        user = Mock()
        user.groups.exclude.return_value.exists.return_value = False
        with patch.dict(sys.modules, {'accounts.models': models}), patch('django.contrib.auth.models.Group.objects.create') as create:
            create.return_value.pk = 91
            policy._reader_access(user, CONFIG)
            source = models.Policy.call_args.kwargs['source']
            self.assertEqual(source, 'permit (principal in Role::"91", action in [Santa::Action::"NOOP", '
                             'Santa::Action::"viewConfiguration", Santa::Action::"viewRule", '
                             'Santa::Action::"viewRuleSet", Santa::Action::"viewTarget", '
                             'Santa::Action::"viewScopedClientMode", Santa::Action::"viewScopedPathRegex"], resource);')
            models.Policy.return_value.full_clean.assert_called_once()
            user.groups.add.assert_called_once_with(create.return_value)
            user.groups.add.reset_mock()
            models.ProvisionedRole.objects.filter.return_value.first.return_value = SimpleNamespace(group=create.return_value)
            with self.assertRaisesRegex(RuntimeError, 'reader policy'):
                policy._reader_access(user, CONFIG)
            user.groups.add.assert_not_called()

    def test_reader_upgrades_only_the_original_managed_policy(self):
        models = Mock()
        models.format_policies.side_effect = lambda text: text
        name = 'Santa Read Only (' + CLIENT + ')'
        group = SimpleNamespace(pk=91, name=name)
        models.ProvisionedRole.objects.filter.return_value.first.return_value = SimpleNamespace(group=group)
        current = models.Policy.objects.filter.return_value.select_for_update.return_value.first.return_value
        current.name, current.is_active, current.type = name, True, models.Policy.Type.CEDAR
        current.source = ('permit (principal in Role::"91", action in [Santa::Action::"NOOP", '
                          'Santa::Action::"viewConfiguration", Santa::Action::"viewRule", '
                          'Santa::Action::"viewRuleSet", Santa::Action::"viewTarget"], resource);')
        user = Mock()
        user.groups.exclude.return_value.exists.return_value = False
        with patch.dict(sys.modules, {'accounts.models': models}):
            policy._reader_access(user, CONFIG)
            self.assertIn('viewScopedClientMode', current.source)
            self.assertIn('viewScopedPathRegex', current.source)
            policy._reader_access(user, CONFIG)
            current.full_clean.assert_called_once()
            current.save.assert_called_once_with(update_fields=['source', 'updated_at'])
            current.source = current.source.replace('viewTarget', 'viewEnrollment')
            user.groups.add.reset_mock()
            with self.assertRaisesRegex(RuntimeError, 'reader policy'):
                policy._reader_access(user, CONFIG)
            user.groups.add.assert_not_called()
            current.save.assert_called_once()

    def test_configuration_is_explicit_and_rejects_partial_or_cookie_only_setup(self):
        with patch.dict(os.environ, {}, clear=True):
            namespace = {}
            policy._entra_settings(None, namespace)
            self.assertNotIn('AZD_SANTA_ENTRA', namespace)
            os.environ['AZD_SANTA_ENTRA_TENANT_ID'] = TENANT
            with self.assertRaises(ImproperlyConfigured):
                policy._entra_settings(ORIGIN, namespace)
            os.environ.update(AZD_SANTA_ENTRA_CLIENT_ID=CLIENT,
                              AZD_SANTA_ENTRA_OPERATOR_OBJECT_ID=OPERATOR,
                              AZD_SANTA_ENTRA_CLIENT_SECRET_SHA256=sha256(b'synthetic').hexdigest())
            for bad in ({'SESSION_COOKIE_SAMESITE': 'Strict'},
                        {'SESSION_ENGINE': 'django.contrib.sessions.backends.signed_cookies'}):
                with self.assertRaises(ImproperlyConfigured):
                    policy._entra_settings(ORIGIN, bad)
            with self.assertRaises(ImproperlyConfigured):
                policy._entra_settings(None, namespace)
            with patch.object(policy.os, 'open', return_value=5), \
                    patch.object(policy.os, 'fdopen', return_value=BytesIO(b'wrong')):
                with self.assertRaises(ImproperlyConfigured):
                    policy._entra_settings(ORIGIN, namespace)
            with patch.object(policy.os, 'open', return_value=5), \
                    patch.object(policy.os, 'fdopen', return_value=BytesIO(b'synthetic')):
                policy._entra_settings(ORIGIN, namespace)
            self.assertEqual(namespace['AZD_SANTA_ENTRA'], CONFIG)

    @patch('requests.Session')
    @patch('requests.request')
    def test_federated_exchange_selects_one_identity_and_never_falls_back(self, http, session):
        selector = ('/subscriptions/' + TENANT + '/resourceGroups/rg-azd-santa-vm-school01'
                    '/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-santa-operator')
        flow = self.start()
        config = dict(CONFIG, secret=selector)
        imds = session.return_value.__enter__.return_value
        answer = imds.get.return_value.__enter__.return_value
        answer.status_code = 200
        for value in ('synthetic-one', 'synthetic-two'):
            answer.json.return_value = {'access_token': value}
            http.side_effect = [MockContext(response) for response in self.response(flow)]
            policy._entra_exchange(config, 'synthetic-code', flow)
            form = parse_qs(http.call_args_list[-2].kwargs['data'])
            self.assertEqual(form['client_assertion'], [value])
            self.assertNotIn('client_secret', form)
            self.assertEqual(imds.get.call_args.kwargs['params']['mi_res_id'], selector)
            self.assertFalse(imds.trust_env)
            self.assertFalse(imds.get.call_args.kwargs['allow_redirects'])
        answer.status_code = 403
        with self.assertRaises(ValueError):
            policy._entra_client_auth(selector)

    @patch('requests.request')
    def test_code_exchange_and_signed_claim_checks(self, http):
        flow = self.start()
        claims = self.exchange(http, flow)
        self.assertTrue(policy._entra_claims(CONFIG, claims, flow['nonce']))
        exchange = http.call_args_list[1]
        self.assertEqual(exchange.args, ('POST', AUTHORITY + '/oauth2/v2.0/token'))
        form = parse_qs(exchange.kwargs['data'])
        self.assertEqual(form['code_verifier'], [flow['verifier']])
        self.assertEqual(form['client_id'], [CLIENT])
        self.assertEqual(form['redirect_uri'], [ORIGIN + policy.OIDC_CALLBACK])
        self.assertTrue(all(not call.kwargs['allow_redirects'] for call in http.call_args_list))

    @patch('requests.request')
    def test_wrong_issuer_audience_and_expiry(self, http):
        flow = self.start()
        for field, value in (('iss', AUTHORITY), ('aud', OPERATOR), ('aud', [CLIENT]), ('exp', 1)):
            with self.subTest(field=field, value=value), self.assertRaises(jwt.PyJWTError):
                self.exchange(http, flow, **{field: value})

    @patch('requests.request')
    def test_signing_key_issuer_must_cover_the_configured_tenant(self, http):
        flow = self.start()
        claims = self.exchange(http, flow, key_issuer='https://login.microsoftonline.com/{tenantid}/v2.0')
        self.assertTrue(policy._entra_claims(CONFIG, claims, flow['nonce']))
        for issuer in ('https://login.microsoftonline.com/' + CLIENT + '/v2.0', None):
            with self.subTest(issuer=issuer), self.assertRaisesRegex(ValueError, 'Unknown Entra signing key'):
                self.exchange(http, flow, key_issuer=issuer)

    @patch('requests.request')
    def test_wrong_nonce_tenant_identity_or_role(self, http):
        with patch.object(policy, '_cache_add', return_value=True), patch.object(policy, 'get_user_model') as model:
            for field, value in (('nonce', 'different'), ('tid', CLIENT), ('oid', CLIENT),
                                 ('roles', []), ('roles', ['Santa.Reader']), ('roles', 'Santa.Operator')):
                with self.subTest(field=field, value=value):
                    flow = self.start()
                    http.side_effect = [MockContext(r) for r in self.response(flow, **{field: value})]
                    request = self.request(policy.OIDC_CALLBACK, {'state': flow['state'], 'code': 'synthetic'})
                    self.assertEqual(policy._entra_callback(request, CONFIG).status_code, 403)
                    self.assertNotIn(policy.OIDC_PROOF, self.session)
            model.assert_not_called()

    @patch.object(policy, '_cache_add', return_value=False)
    @patch.object(policy, '_entra_exchange')
    def test_wrong_stale_and_consumed_state_skip_token_exchange(self, exchange, claim):
        for case in ('wrong', 'stale', 'used', 'duplicate'):
            with self.subTest(case=case):
                flow = self.start()
                if case == 'stale':
                    flow['issued'] -= policy.OIDC_FLOW_SECONDS
                state = 'wrong' if case == 'wrong' else flow['state']
                states = [state, state] if case == 'duplicate' else [state]
                request = self.request(policy.OIDC_CALLBACK, {'state': states, 'code': 'synthetic'})
                self.assertEqual(policy._entra_callback(request, CONFIG).status_code, 403)
                self.assertNotIn(policy.OIDC_FLOW, self.session)
        exchange.assert_not_called()
        claim.assert_called_once()

    @override_settings(AZD_SANTA_ENTRA=CONFIG, ALLOWED_HOSTS=[ORIGIN.removeprefix("https://")])
    def test_bound_session_origin_expiry_logout_and_anonymous_sync(self):
        downstream = Mock(side_effect=lambda request: HttpResponse('downstream'))
        middleware = policy.RequireOperatorMFA(downstream)
        with patch.object(policy, 'check_security_store'), patch.object(policy, '_cache_add', return_value=True), \
                patch.object(policy, '_store_operation', return_value=True), patch('requests.request') as http, \
                patch.object(policy, 'get_user_model') as model:
            flow = self.start()
            http.side_effect = [MockContext(response) for response in self.response(flow)]
            User, _ = self.database()
            user = User.objects.create_user(self.user.username, self.user.email, is_superuser=True)
            user.is_remote = True
            user.is_service_account = False
            persisted_password = user.password
            save = user.save

            def signal_save(*, update_fields):
                # Mirrors Zentral remote user's save(update_fields=['last_login']).
                self.assertEqual(update_fields, ['last_login'])
                user.set_unusable_password()
                save(update_fields=update_fields)

            user.save = signal_save
            persisted_hash = user.get_session_auth_hash()
            model.return_value.objects.get_or_create.return_value = (user, True)
            params = {'state': flow['state'], 'code': 'synthetic', 'next': 'https://example.invalid'}
            request = self.request(policy.OIDC_CALLBACK, params)
            callback = middleware(request)
            self.assertEqual(callback.url, '/')
            model.return_value.objects.get_or_create.assert_called_once_with(
                username=self.user.username, defaults={'email': self.user.email, 'is_remote': True, 'is_superuser': True})
            self.assertEqual(request.get_full_path_info(), policy.OIDC_CALLBACK)
            self.assertEqual(user.password, persisted_password)
            self.assertEqual(self.session[HASH_SESSION_KEY], persisted_hash)
            self.user = user
            self.assertEqual(middleware(self.request('/', user=user)).content, b'downstream')
            self.assertEqual(callback['Cache-Control'], 'no-store')
            self.assertNotIn('mfa_authenticated', self.session)
            self.assertNotIn(policy.OIDC_FLOW, self.session)
            self.assertTrue(policy.entra_enrollment_evidence(self.user, ORIGIN))
            self.assertFalse(policy.entra_enrollment_evidence(self.user, 'https://example.invalid'))
            self.assertTrue(policy._entra_session(self.request('/', user=self.user), CONFIG))
            self.assertFalse(policy._entra_session(self.request('/', user=self.user, secure=False), CONFIG))
            self.session[policy.OIDC_PROOF]['expires'] = 1
            self.assertFalse(policy._entra_session(self.request('/', user=self.user), CONFIG))

            request = self.request('/accounts/logout/', method='POST', user=self.user)
            request._dont_enforce_csrf_checks = True
            middleware = policy.RequireOperatorMFA(LogoutView.as_view())
            response = middleware(request)
            self.assertEqual(response.url, '/signed-out/')
            self.assertEqual(self.session, {})

            self.assertEqual(policy.RequireOperatorMFA(downstream)(
                self.request('/santa/sync/synthetic')).content, b'downstream')

    @override_settings(AZD_SANTA_ENTRA=CONFIG, ALLOWED_HOSTS=[ORIGIN.removeprefix("https://")])
    def test_authenticated_login_with_next_passes_through_without_new_flow(self):
        self.session['_auth_user_backend'] = policy.LOCAL_BACKEND
        self.session[policy.OIDC_PROOF] = dict(policy._stamp(self.user), expires=time.time() + 60,
                                               client=CLIENT, origin=ORIGIN)
        request = self.request('/accounts/login/?next=/', user=self.user)
        self.assertTrue(policy._entra_session(request, CONFIG))
        downstream = Mock(return_value=HttpResponse('login view'))
        with patch.object(policy, 'check_security_store'), patch.object(policy, '_entra_start') as start:
            response = policy.RequireOperatorMFA(downstream)(request)
        downstream.assert_called_once_with(request)
        start.assert_not_called()
        self.assertIs(response, downstream.return_value)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn('Location', response)
        self.assertNotIn(policy.OIDC_FLOW, self.session)
        self.assertTrue(policy._entra_session(request, CONFIG))

    def database(self):
        from django.contrib.sessions.models import Session as SessionRow

        self.assertEqual(connection.settings_dict['NAME'], ':memory:')
        User = get_user_model()
        with connection.schema_editor() as schema:
            schema.create_model(User)
            schema.create_model(SessionRow)

        def cleanup():
            with connection.schema_editor() as schema:
                schema.delete_model(SessionRow)
                schema.delete_model(User)

        self.addCleanup(cleanup)
        return User, SessionRow

    def test_failed_first_login_rolls_back_user_and_database_session(self):
        from django.contrib.sessions.backends.db import SessionStore

        User, SessionRow = self.database()

        def create_remote(username, defaults):
            # Django's fixture user lacks Zentral's remote-account fields.
            user = User.objects.create_user(username, defaults['email'], is_superuser=True)
            user.is_remote, user.is_service_account = True, False
            return user, True

        for failure in ('session', 'evidence', 'unconfirmed'):
            with self.subTest(failure=failure):
                self.session = SessionStore()
                flow = self.start()
                request = self.request(policy.OIDC_CALLBACK, {'state': flow['state'], 'code': 'synthetic'})
                save = self.session.save

                def persist(*args, **kwargs):
                    save(*args, **kwargs)
                    if failure == 'session' and policy.OIDC_PROOF in self.session:
                        raise RuntimeError('session write failed')

                with patch.object(policy, '_cache_add', return_value=True), patch('requests.request') as http, \
                        patch.object(policy, 'get_user_model') as model, patch.object(self.session, 'save', persist), \
                        patch.object(policy, '_store_operation', return_value=None) as evidence:
                    http.side_effect = [MockContext(r) for r in self.response(flow)]
                    model.return_value.objects.get_or_create.side_effect = create_remote
                    if failure == 'evidence':
                        evidence.side_effect = RuntimeError('evidence write failed')
                    response = policy._entra_callback(request, CONFIG)
                self.assertEqual(response.status_code, 503)
                model.return_value.objects.get_or_create.assert_called_once()
                self.assertEqual(evidence.call_count, 0 if failure == 'session' else 1)
                self.assertFalse(User.objects.exists())
                self.assertFalse(SessionRow.objects.exists())
                self.assertFalse(request.user.is_authenticated)
                self.assertIsNone(self.session.session_key)
                self.assertEqual(dict(self.session.items()), {})

    @override_settings(AZD_SANTA_ENTRA=CONFIG, USE_TZ=False, TIME_ZONE='UTC')
    def test_returning_operator_evidence_requires_committed_login(self):
        from django.contrib.sessions.backends.db import SessionStore

        User, SessionRow = self.database()
        previous = datetime(2025, 1, 1, 12, 0)
        user = User.objects.create_user(self.user.username, self.user.email, is_superuser=True, last_login=previous)
        user.is_remote, user.is_service_account = True, False
        keys = set()

        def store(script, key, *args):
            if 'SET' in script:
                keys.add(key)
                return True
            return key in keys

        with patch.object(policy, '_cache_add', return_value=True), patch('requests.request') as http, \
                patch.object(policy, 'get_user_model') as model, patch.object(policy, '_store_operation', store):
            model.return_value.objects.get_or_create.return_value = (user, False)

            def callback():
                self.session = SessionStore()
                flow = self.start()
                http.side_effect = [MockContext(r) for r in self.response(flow)]
                request = self.request(policy.OIDC_CALLBACK, {'state': flow['state'], 'code': 'synthetic'})
                return policy._entra_callback(request, CONFIG)

            with patch.object(connection, 'commit', side_effect=DatabaseError('commit failed')):
                self.assertEqual(callback().status_code, 503)
            self.assertEqual(len(keys), 1)
            self.assertFalse(SessionRow.objects.exists())
            self.assertIsNone(self.session.session_key)
            user.refresh_from_db()
            self.assertEqual(user.last_login, previous)
            self.assertFalse(policy.entra_enrollment_evidence(user, ORIGIN))

            keys.clear()
            with patch.object(user, 'save'):  # Signal changes only the in-memory timestamp.
                self.assertEqual(callback().status_code, 503)
            self.assertFalse(keys)
            self.assertEqual(callback().status_code, 302)
            user.refresh_from_db()
            self.assertTrue(policy.entra_enrollment_evidence(user, ORIGIN))
            user.last_login = user.last_login.replace(tzinfo=timezone.utc)
            self.assertTrue(policy.entra_enrollment_evidence(user, ORIGIN))

    def test_failed_returning_login_does_not_refresh_enrollment_evidence(self):
        from django.contrib.auth.signals import user_logged_in

        flow = self.start()
        user = get_user_model()(pk=self.user.pk, username=self.user.username, email=self.user.email,
                                is_active=True, is_superuser=True)
        user.is_remote, user.is_service_account = True, False
        user.set_unusable_password()
        user.save = Mock()
        user.last_login = time.time()
        request = self.request(policy.OIDC_CALLBACK, {'state': flow['state'], 'code': 'synthetic'})
        with patch.object(policy, '_cache_add', return_value=True), \
                patch.object(policy, '_store_operation') as evidence, \
                patch.object(policy, '_entra_exchange', return_value=jwt.decode(
                    self.token(flow), options={'verify_signature': False})), \
                patch.object(policy, 'get_user_model') as model, \
                patch.object(user_logged_in, 'send', side_effect=RuntimeError('synthetic signal failure')):
            model.return_value.objects.get_or_create.return_value = (user, False)
            self.assertEqual(policy._entra_callback(request, CONFIG).status_code, 503)
            self.assertEqual(self.session, {})
            evidence.assert_not_called()

    def test_local_only_recovery_probe_reaches_login(self):
        middleware = policy.RequireOperatorMFA(lambda request: HttpResponse('local'))
        self.assertEqual(middleware(self.request('/accounts/login/?recovery=1')).content, b'local')

    @override_settings(AZD_SANTA_ENTRA=CONFIG, ALLOWED_HOSTS=[ORIGIN.removeprefix("https://")])
    def test_local_recovery_and_readiness_keep_existing_route(self):
        policy_middleware = policy.RequireOperatorMFA(lambda request: HttpResponse('local'))
        with patch.object(policy, 'check_security_store'):
            self.assertEqual(policy_middleware(self.request('/accounts/login/')).status_code, 302)
            self.assertEqual(policy_middleware(self.request('/accounts/login/?recovery=1')).content, b'local')
            self.assertEqual(policy_middleware(self.request('/accounts/login/', secure=False)).content, b'local')
            self.assertEqual(policy_middleware(self.request(policy.OIDC_CALLBACK, secure=False)).status_code, 403)


class MockContext:
    def __init__(self, response):
        self.response = response

    def __enter__(self):
        return self.response

    def __exit__(self, *_):
        pass


if __name__ == '__main__':
    unittest.main()
