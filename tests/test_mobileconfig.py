import json
import plistlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
VALIDATOR = ROOT / "scripts" / "test_mobileconfig.py"


class BootstrapRulesTests(unittest.TestCase):
    def setUp(self):
        lock = json.loads((ROOT / "package" / "santa.lock.json").read_text(encoding="utf-8"))
        identity = lock["identity"]
        bundle_ids = identity["applicationBundleIds"] + identity["baselineSystemExtensionBundleIds"]
        self.rules = [
            {
                "identifier": f"{identity['teamId']}:{bundle_id}",
                "policy": "ALLOWLIST",
                "rule_type": "SIGNINGID",
            }
            for bundle_id in bundle_ids
        ]
        self.config = {
            "PayloadType": "com.northpolesec.santa",
            "PayloadIdentifier": "com.example.santa.settings",
            "PayloadUUID": "6E70B113-0DD0-4A3D-8A8B-43BC077071ED",
            "ClientMode": 1,
            "StaticRules": self.rules,
        }
        self.payloads = [self.config]

    def validate(self, filename="40-configuration.mobileconfig", *, replace_xml=None):
        profile = {
            "PayloadType": "Configuration",
            "PayloadIdentifier": "com.example.santa",
            "PayloadUUID": "4D0DFE79-A7B0-4D0E-91AF-B9C7286DE299",
            "PayloadContent": self.payloads,
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / filename
            data = plistlib.dumps(profile)
            if replace_xml is not None:
                original, replacement = replace_xml
                self.assertEqual(data.count(original), 1)
                data = data.replace(original, replacement)
            path.write_bytes(data)
            return subprocess.run(
                [sys.executable, str(VALIDATOR), directory],
                capture_output=True,
                text=True,
                check=False,
            )

    def assert_rejected(self, message="StaticRules must contain exactly the seven"):
        result = self.validate()
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(message, result.stderr)

    def test_malformed_payload_type(self):
        self.config["PayloadType"] = ["com.northpolesec.santa"]
        self.assert_rejected("nested PayloadType must be a nonempty string")

    def test_missing_payload_type(self):
        del self.config["PayloadType"]
        self.assert_rejected("nested payload missing PayloadType")

    def test_wrong_payload_type(self):
        self.config["PayloadType"] = "com.example.unrelated"
        self.assert_rejected("expected exactly one nested com.northpolesec.santa payload")

    def test_santa_payload_in_wrong_profile(self):
        result = self.validate("45-other.mobileconfig")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("located in 40-configuration.mobileconfig", result.stderr)

    def test_duplicate_santa_payload_type(self):
        duplicate = dict(
            self.config,
            PayloadIdentifier="com.example.santa.duplicate",
            PayloadUUID="82F79B33-9D11-4F00-8C7E-4318C0C8EE88",
        )
        self.payloads.append(duplicate)
        self.assert_rejected("expected exactly one nested com.northpolesec.santa payload")

    def test_santa_payload_after_unrelated_payload(self):
        self.payloads.insert(0, {
            "PayloadType": "com.example.unrelated",
            "PayloadIdentifier": "com.example.unrelated.settings",
            "PayloadUUID": "18A21F3E-A0B5-43AC-A3C1-9F17D7727BFF",
            "StaticRules": [],
        })
        result = self.validate()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_monitor_mode_requires_a_plist_integer(self):
        for mode in (True, 1.0):
            with self.subTest(mode=type(mode).__name__):
                self.config["ClientMode"] = mode
                self.assert_rejected("ClientMode 1 (MONITOR)")

    def test_rejects_duplicate_client_mode(self):
        key = b"<key>ClientMode</key>"
        result = self.validate(replace_xml=(key, key + b"<integer>2</integer>" + key))
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("duplicate plist dictionary key", result.stderr)

    def test_rejects_duplicate_key_in_bootstrap_rule(self):
        value = f"<string>{self.rules[0]['identifier']}</string>".encode()
        result = self.validate(replace_xml=(value, value + b"<key>identifier</key>" + value))
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("duplicate plist dictionary key", result.stderr)

    def test_missing_array(self):
        del self.config["StaticRules"]
        self.assert_rejected()

    def test_duplicate_replacing_required_rule(self):
        self.rules[0] = self.rules[1].copy()
        self.assert_rejected()

    def test_extra_duplicate_rule(self):
        self.rules.append(self.rules[0].copy())
        self.assert_rejected()

    def test_changed_policy(self):
        self.rules[0]["policy"] = "BLOCKLIST"
        self.assert_rejected()

    def test_wrong_rule_type(self):
        self.rules[0]["rule_type"] = "TEAMID"
        self.assert_rejected()

    def test_unapproved_identifier(self):
        team_id, _ = self.rules[0]["identifier"].split(":", 1)
        self.rules[0]["identifier"] = f"{team_id}:com.example.unapproved"
        self.assert_rejected()

    def test_unpinned_team_id(self):
        _, bundle_id = self.rules[0]["identifier"].split(":", 1)
        self.rules[0]["identifier"] = f"EXAMPLE123:{bundle_id}"
        self.assert_rejected()

    def test_valid_arbitrary_order(self):
        self.rules.reverse()
        result = self.validate()
        self.assertEqual(result.returncode, 0, result.stderr)
