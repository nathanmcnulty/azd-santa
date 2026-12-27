"""Exercise local verification with synthetic Django and security-store boundaries."""
import ast
import hashlib
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


POLICY = Path(__file__).resolve().parents[1] / 'experiments/server/operator_mfa.py'


class PermissionDenied(Exception):
    pass


class LocalVerification(unittest.TestCase):
    def setUp(self):
        # Load the actual policy and substitute only external dependencies.
        tree = ast.parse(POLICY.read_text())
        tree.body = [node for node in tree.body
                     if not (isinstance(node, ast.ImportFrom) and node.module.startswith('django'))
                     and not (isinstance(node, ast.Import) and node.names[0].name == 'pyotp')]
        self.policy = {
            'PermissionDenied': PermissionDenied,
            'HttpResponse': lambda body, status: SimpleNamespace(content=body, status_code=status),
            'logout': Mock(side_effect=lambda request: request.session.clear()),
            'constant_time_compare': lambda left, right: left == right,
            'salted_hmac': lambda salt, value: hashlib.sha256(value.encode()),
            'pyotp': SimpleNamespace(TOTP=lambda secret: SimpleNamespace(at=lambda step: '123456')),
        }
        exec(compile(tree, str(POLICY), 'exec'), self.policy)
        backend = self.policy['LOCAL_BACKEND']
        self.device = SimpleNamespace(TYPE='TOTP', pk=1, secret='synthetic')
        self.user = SimpleNamespace(pk=1, backend=backend, is_authenticated=True, is_active=True,
                                    is_remote=False, is_service_account=False, has_usable_password=lambda: True,
                                    get_session_auth_hash=lambda: 'synthetic-hash',
                                    usertotp_set=SimpleNamespace(all=lambda: [self.device]),
                                    userwebauthn_set=SimpleNamespace(all=lambda: []))
        user_model = SimpleNamespace(objects=SimpleNamespace(get=lambda pk: self.user), DoesNotExist=LookupError)
        self.policy['get_user_model'] = lambda: user_model
        self.token_data = {'user_id': 1, 'auth_backend': backend,
                           'azd_nonce': 'a' * 43, 'azd_auth_hash': 'synthetic-hash'}
        self.policy['signing'] = SimpleNamespace(loads=Mock(return_value=self.token_data), BadSignature=ValueError)
        self.policy['resolve'] = lambda path, **kwargs: SimpleNamespace(view_name='accounts:verify_totp')
        self.store = self.policy['_store_operation'] = Mock()
        self.request = SimpleNamespace(method='POST', path_info='/verify/',
                                       user=SimpleNamespace(is_authenticated=False),
                                       session={'verification_token': 'synthetic-token',
                                                'webauthn_challenge': 'synthetic-challenge'})
        self.login = Mock()
        self.middleware = self.policy['RequireOperatorMFA'](self.verify_view)
        settings = SimpleNamespace(SECRET_KEY='synthetic')
        config = patch.dict(sys.modules, {'django.conf': SimpleNamespace(settings=settings)})
        config.start()
        self.addCleanup(config.stop)

    def verify_view(self, request):
        user, proof = self.policy['prepare_mfa'](
            request, self.user, self.device, '123456', verification_token=request.session['verification_token'])
        self.login(user)
        self.policy['complete_mfa'](request, proof)

    def test_interruption_after_readiness_clears_session_and_returns_sanitized_503(self):
        for prior_operations in ([1], [1, 1], [1, 1, 1]):
            with self.subTest(prior_operations=len(prior_operations)):
                self.request.session.update(verification_token='synthetic-token', webauthn_challenge='synthetic')
                self.store.reset_mock()
                self.store.side_effect = [*prior_operations, RuntimeError('private store diagnostic')]
                if len(prior_operations) == 1:
                    response = self.middleware(self.request)
                else:
                    with self.assertRaises(self.policy['VerificationStoreUnavailable']) as raised:
                        self.middleware(self.request)
                    # Django calls this hook after the view unwinds.
                    response = self.middleware.process_exception(self.request, raised.exception)
                self.assertEqual(response.status_code, 503)
                self.assertEqual(response.content, 'Verification is temporarily unavailable. Try again later.')
                self.assertEqual(self.request.session, {})
                self.assertEqual(self.store.call_count, len(prior_operations) + 1)
                self.assertEqual(self.store.call_args_list[0].args, ('return 1',))
                self.login.assert_not_called()

    def test_negative_claims_keep_existing_denial(self):
        for operations, message in (([1, 1, 0], 'Verification expired or was already used'),
                                    ([1, 1, 1, 0], 'Use a new verification code')):
            with self.subTest(message=message):
                self.request.session['verification_token'] = 'synthetic-token'
                self.store.reset_mock()
                self.store.side_effect = operations
                with self.assertRaisesRegex(PermissionDenied, message) as raised:
                    self.middleware(self.request)
                self.assertIsNone(self.middleware.process_exception(self.request, raised.exception))
                self.assertEqual(self.request.session, {})
                self.assertEqual(self.store.call_count, len(operations))
                self.login.assert_not_called()

    def test_invalid_challenge_never_claims_store_authority(self):
        self.token_data['azd_nonce'] = 'invalid'
        with self.assertRaisesRegex(PermissionDenied, 'Verification expired or was already used'):
            self.verify_view(self.request)
        self.store.assert_not_called()
        self.login.assert_not_called()
        self.assertEqual(self.request.session, {})

    def test_successful_claims_still_issue_a_proof(self):
        self.store.side_effect = [1, 1, 1, 1]
        self.middleware(self.request)
        self.login.assert_called_once_with(self.user)
        self.assertTrue(self.request.session['mfa_authenticated'])
        self.assertEqual(self.request.session[self.policy['PROOF']]['user'], '1')
        self.assertNotIn('verification_token', self.request.session)
