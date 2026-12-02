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

    def validate(self):
        profile = {
            "PayloadType": "Configuration",
            "PayloadIdentifier": "com.example.santa",
            "PayloadUUID": "4D0DFE79-A7B0-4D0E-91AF-B9C7286DE299",
            "PayloadContent": [self.config],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "40-configuration.mobileconfig"
            path.write_bytes(plistlib.dumps(profile))
            return subprocess.run(
                [sys.executable, str(VALIDATOR), directory],
                capture_output=True,
                text=True,
                check=False,
            )

    def assert_rejected(self):
        result = self.validate()
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("StaticRules must contain exactly the seven", result.stderr)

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
