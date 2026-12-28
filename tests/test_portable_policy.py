"""Run separately with Django so the test database cannot leak into other suites."""
import os
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import django
from django.conf import settings
from django.db import connection, models, transaction
from cryptography.exceptions import InvalidTag

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'experiments/server'))
import portable_policy as p
import policy_command as command

settings.configure(INSTALLED_APPS=[__name__], DATABASES={'default': {
    'ENGINE': 'django.db.backends.sqlite3', 'NAME': ':memory:'}})
django.setup()


class Record(models.Model):
    class Meta:
        abstract = True
        app_label = __name__.split('.')[-1]


class Configuration(Record):
    batch_size = models.IntegerField(default=50)
    full_sync_interval = models.IntegerField(default=600)
    sync_incident_severity = models.IntegerField(default=0)
    for name, value in p.DEFAULTS.items():
        locals()[name] = value


class Target(Record):
    type = models.CharField(max_length=16)
    identifier = models.CharField(max_length=256)


class RuleSet(Record):
    name = models.CharField(max_length=256, unique=True)


class Secret(Record):
    request_count = models.IntegerField(default=0)


class Enrollment(Record):
    secret = models.ForeignKey(Secret, on_delete=models.PROTECT)


class Override(Record):
    configuration = models.ForeignKey(Configuration, on_delete=models.CASCADE)


class Rule(Record):
    configuration = models.ForeignKey(Configuration, on_delete=models.CASCADE)
    ruleset = models.ForeignKey(RuleSet, null=True, on_delete=models.CASCADE)
    target = models.ForeignKey(Target, on_delete=models.PROTECT)
    policy = models.IntegerField()
    is_voting_rule = models.BooleanField(default=False)
    cel_expr = models.TextField(blank=True)
    for name in p.RULE_FIELDS[1:4]:
        locals()[name] = models.TextField(blank=True)
    for name in p.RULE_FIELDS[4:]:
        locals()[name] = models.JSONField(default=list, blank=True)
    tags = models.ManyToManyField(Target, related_name='+')
    excluded_tags = models.ManyToManyField(Target, related_name='+')


db = SimpleNamespace(Configuration=Configuration, Rule=Rule, RuleSet=RuleSet, Target=Target,
                     Enrollment=Enrollment, EnrolledMachine=Override, ScopedClientMode=Override, ScopedPathRegex=Override, VotingGroup=Override)


class Portable(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with connection.schema_editor() as editor:
            for model in (Configuration, Target, RuleSet, Secret, Enrollment, Override, Rule):
                editor.create_model(model)

    def setUp(self):
        self.tx = transaction.atomic()
        self.tx.__enter__()
        self.addCleanup(self.rollback)
        self.request = dict(operator_username='operator', serial='serial', hardware_uuid='device',
                            source_commit='pin', origin='https://original.invalid', secret='not exported')
        self.scope = p.scope(self.request)
        self.key = os.urandom(32)
        self.cfg = Configuration.objects.create(full_sync_interval=123)
        self.rule = Rule.objects.create(configuration=self.cfg, policy=2, excluded_primary_users=['staff'],
                                        description='Test policy', ruleset=RuleSet.objects.create(name='Apps'),
                                        target=Target.objects.create(type='BINARY', identifier='a' * 64))

    def rollback(self):
        transaction.set_rollback(True)
        self.tx.__exit__(None, None, None)

    def snapshot(self):
        return p.snapshot(db, self.cfg, self.scope)

    def test_new_origin_and_new_ids(self):
        policy = self.snapshot()
        archive = p.pack(policy, self.key)
        self.assertNotIn(b'Test policy', archive)
        self.assertNotIn(b'original.invalid', p.encode(policy))
        self.assertNotIn(b'not exported', p.encode(policy))
        self.assertLess(len(archive), len(p.encode(policy)))
        updated = dict(self.request, origin='https://new.invalid', secret='fresh')
        restored = p.unpack(archive, self.key, p.scope(updated))
        replacement = Configuration.objects.create()
        Rule.objects.all().delete()
        Target.objects.all().delete()
        RuleSet.objects.all().delete()
        with transaction.atomic():
            p.apply(db, replacement, restored)
        self.assertEqual(p.snapshot(db, replacement, self.scope), policy)
        self.assertNotEqual(Rule.objects.get().target_id, self.rule.target_id)

    def test_validation_failure_rolls_back_all_writes(self):
        policy = self.snapshot()
        replacement = Configuration.objects.create()
        with patch.object(Rule, 'save', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError), transaction.atomic():
                p.apply(db, replacement, policy)
        replacement.refresh_from_db()
        self.assertEqual(replacement.full_sync_interval, 600)
        self.assertFalse(Rule.objects.filter(configuration=replacement).exists())

    def test_wrong_key_corruption_and_wrong_device(self):
        archive = p.pack(self.snapshot(), self.key)
        with self.assertRaises(InvalidTag):
            p.unpack(archive, os.urandom(32), self.scope)
        with self.assertRaises(InvalidTag):
            p.unpack(archive[:-1], self.key, self.scope)
        for field in ('hardware_uuid', 'serial', 'operator_username', 'source_commit'):
            with self.assertRaises(ValueError):
                p.unpack(archive, self.key, p.scope(dict(self.request, **{field: 'different'})))

    def test_cannot_drop_tags_or_overrides(self):
        Override.objects.create(configuration=self.cfg)
        with self.assertRaises(ValueError):
            self.snapshot()
        Override.objects.all().delete()
        self.rule.tags.add(self.rule.target)
        with self.assertRaises(ValueError):
            self.snapshot()

    def test_unsupported_config_and_action(self):
        self.cfg.client_mode = 2
        with self.assertRaises(ValueError):
            self.snapshot()
        self.cfg.client_mode = 1
        self.rule.policy = 4
        self.rule.save()
        with self.assertRaises(ValueError):
            self.snapshot()

    def test_replacement_must_be_pristine(self):
        policy = self.snapshot()
        secret = Secret.objects.create(request_count=1)
        enrollment = Enrollment.objects.create(secret=secret)
        with self.assertRaises(ValueError):
            p.restore(db, self.cfg, enrollment, [], policy)
        Rule.objects.all().delete()
        with self.assertRaises(ValueError):
            p.restore(db, self.cfg, enrollment, [], policy)
        secret.request_count = 0
        secret.save()
        with self.assertRaisesRegex(ValueError, 'customized'):
            p.restore(db, self.cfg, enrollment, [], policy)
        self.cfg.full_sync_interval = 600
        self.cfg.save()
        with self.assertRaises(ValueError):
            p.restore(db, self.cfg, enrollment, [{}], policy)
        p.restore(db, self.cfg, enrollment, [], policy)
        self.cfg.refresh_from_db()
        self.assertEqual(self.snapshot(), policy)
        with self.assertRaises(ValueError):
            p.restore(db, self.cfg, enrollment, [], policy)

    def test_size_with_distinct_hashes(self):
        policy = self.snapshot()
        template = policy['rules'][0]
        policy['rules'] = [dict(template, identifier=p.hashlib.sha256(str(i).encode()).hexdigest())
                           for i in range(1000)]
        archive = p.pack(policy, self.key)
        self.assertEqual(p.unpack(archive, self.key, self.scope), policy)
        print(f"1000 synthetic rules: {len(p.encode(policy))} bytes, sealed: {len(archive)} bytes")
        self.assertLess(len(archive), 65536)

    def test_worker_syntax(self):
        compile(command.WORKER, '<worker>', 'exec')

    def test_host_rejects_changed_binding_before_docker(self):
        import test_operator_setup_host
        import test_pilot_enrollment
        sample = test_pilot_enrollment.EnrollmentTests()
        sample.setUpClass()
        request = sample.request()
        b = test_operator_setup_host.request()['context']['binding']
        b.update(SourceCommit=command.pilot.SOURCE,
                 RemoteProgramSha256=command.host.sha(Path(command.host.__file__).read_bytes()))
        request.update(operator_username='entra-' + b['TenantId'] + '-' + b['SubscriptionId'],
                       deployment_sha256=command.host.sha(p.encode(b)))
        intent = dict(request=request, binding=b, scope='one-pilot-enrollment-attempt-v1',
                      context_sha256=command.host.sha(p.encode(request)))
        with patch.object(command.host, 'attest_metadata') as metadata, patch.object(
                command.host, 'attest_runtime', return_value={'web': 'selected'}) as runtime:
            self.assertEqual(command.attest(intent), 'selected')
            b['VmInstanceId'] = b['SubscriptionId']
            with self.assertRaises(ValueError):
                command.attest(intent)
            self.assertEqual(metadata.call_count, 1)
            self.assertEqual(runtime.call_count, 1)

    def test_private_publication_preserves_existing_copy(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d, patch.object(command.pilot, 'private_directory'):
            path = Path(d)/'policy'
            command.publish(path, b'first')
            with self.assertRaises(FileExistsError):
                command.publish(path, b'second')
            self.assertEqual(command.read(path, 5), b'first')
            self.assertEqual(list(Path(d).iterdir()), [path])
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                command.read(path, 5)
