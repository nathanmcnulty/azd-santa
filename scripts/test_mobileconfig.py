#!/usr/bin/env python3
"""Offline semantic validation for generated Apple configuration profiles."""

from __future__ import annotations

import json
import plistlib
import sys
from pathlib import Path


class UniqueKeyDict(dict):
    def __setitem__(self, key, value):
        if key in self:
            raise ValueError(f"duplicate plist dictionary key: {key!r}")
        super().__setitem__(key, value)


def validate_bootstrap_rules(rules: object) -> None:
    lock_path = Path(__file__).resolve().parents[1] / "package" / "santa.lock.json"
    identity = json.loads(lock_path.read_text(encoding="utf-8"))["identity"]
    bundle_ids = set(identity["applicationBundleIds"]) | set(
        identity["baselineSystemExtensionBundleIds"]
    )
    if len(bundle_ids) != 7:
        raise ValueError("Santa lock must define seven distinct bootstrap bundle identifiers")

    expected_rules = [
        {
            "rule_type": "SIGNINGID",
            "identifier": f"{identity['teamId']}:{bundle_id}",
            "policy": "ALLOWLIST",
        }
        for bundle_id in bundle_ids
    ]
    if (
        not isinstance(rules, list)
        or len(rules) != len(expected_rules)
        or any(rule not in rules for rule in expected_rules)
    ):
        raise ValueError(
            "StaticRules must contain exactly the seven lock-derived SIGNINGID ALLOWLIST rules"
        )


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: test_mobileconfig.py <profile-directory>", file=sys.stderr)
        return 2

    profile_dir = Path(sys.argv[1])
    files = sorted(profile_dir.glob("*.mobileconfig"))
    if not files:
        raise ValueError(f"no mobileconfig files found in {profile_dir}")

    config_path = profile_dir / "40-configuration.mobileconfig"
    santa_payloads = []
    identifiers: set[str] = set()
    for path in files:
        with path.open("rb") as stream:
            profile = plistlib.load(stream, dict_type=UniqueKeyDict)
        if profile.get("PayloadType") != "Configuration":
            raise ValueError(f"{path.name}: top-level PayloadType must be Configuration")
        for required in ("PayloadUUID", "PayloadIdentifier", "PayloadContent"):
            if required not in profile:
                raise ValueError(f"{path.name}: missing {required}")
        if not isinstance(profile["PayloadContent"], list):
            raise ValueError(f"{path.name}: PayloadContent must be an array")
        for payload in profile["PayloadContent"]:
            if not isinstance(payload, dict):
                raise ValueError(f"{path.name}: nested payload must be a dictionary")
            for required in ("PayloadType", "PayloadIdentifier", "PayloadUUID"):
                if required not in payload:
                    raise ValueError(f"{path.name}: nested payload missing {required}")
            payload_type = payload["PayloadType"]
            if not isinstance(payload_type, str) or not payload_type.strip():
                raise ValueError(f"{path.name}: nested PayloadType must be a nonempty string")
            if payload_type == "com.northpolesec.santa":
                santa_payloads.append((path, payload))
            identifier = payload["PayloadIdentifier"]
            if identifier in identifiers:
                raise ValueError(f"duplicate nested PayloadIdentifier: {identifier}")
            identifiers.add(identifier)

    if len(santa_payloads) != 1 or santa_payloads[0][0] != config_path:
        raise ValueError(
            "expected exactly one nested com.northpolesec.santa payload across the profile set, "
            f"located in {config_path.name}"
        )
    _, config = santa_payloads[0]
    mode = config.get("ClientMode")
    if type(mode) is not int or mode != 1:
        raise ValueError("Santa configuration must use ClientMode 1 (MONITOR)")
    if "SyncBaseURL" in config:
        raise ValueError("deployment-only baseline must not require a sync server")
    allowed_keys = {
        "PayloadType", "PayloadVersion", "PayloadIdentifier", "PayloadUUID", "ClientMode",
        "EnableSilentMode", "ModeNotificationMonitor", "StaticRules",
    }
    unknown_keys = set(config) - allowed_keys
    if unknown_keys:
        raise ValueError(f"Santa configuration contains unreviewed keys: {sorted(unknown_keys)}")
    validate_bootstrap_rules(config.get("StaticRules"))
    print(f"Validated {len(files)} semantic plist files in MONITOR mode.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
