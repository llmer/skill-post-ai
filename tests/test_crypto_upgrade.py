from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from subprocess import CompletedProcess, run
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills/post-ai/scripts"
sys.path.insert(0, str(SCRIPTS))

from crypto_observe import observe_tls, parse_tls
from crypto_policy import InputError, assess_asset, cyclonedx, decide, load_evidence, load_policy, make_evidence
from post_ai import impact, preflight


POLICY = ROOT / "samples/crypto-upgrade/post-ai.json"
NOW = datetime(2026, 12, 3, 12, tzinfo=timezone.utc)
JWT = {"algorithm": "ML-DSA-65", "exit_code": 0, "valid_accepted": True, "invalid_rejected": True,
       "legacy_accepted": True, "transport_bytes": 4636}


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.raw = json.loads(POLICY.read_text())
        self.policy = load_policy(self.raw)
        self.session = self.policy["assets"]["session-signing"]

    def evidence(self, facts=None, release="release-a", time=NOW):
        return make_evidence(self.policy, self.session, release, JWT if facts is None else facts, time)

    def test_validated_migration_and_transport_limits(self):
        self.assertEqual(decide(self.session, JWT)[0], "verified")
        self.assertEqual(decide(self.session, JWT | {"algorithm": "RS256"})[0], "blocked")
        self.assertEqual(decide(self.session, JWT | {"legacy_accepted": False})[0], "blocked")
        self.assertEqual(decide(self.session, JWT | {"invalid_rejected": False})[0], "blocked")
        self.assertEqual(decide(self.session | {"max_transport_bytes": 4096}, JWT)[0], "blocked")
        self.assertEqual(decide(self.session, JWT | {"transport_bytes": None})[0], "unknown")

    def test_evidence_is_scoped_to_release_and_asset_policy(self):
        evidence = [load_evidence(self.evidence())]
        self.assertEqual(assess_asset(self.policy, self.session, "release-a", evidence, NOW)["status"], "verified")
        self.assertEqual(assess_asset(self.policy, self.session, "release-b", evidence, NOW)["status"], "stale")
        changed_target = self.session | {"target": "another-candidate"}
        self.assertEqual(assess_asset(self.policy, changed_target, "release-a", evidence, NOW)["status"], "stale")
        changed_policy = self.session | {"max_transport_bytes": 4096}
        self.assertEqual(assess_asset(self.policy, changed_policy, "release-a", evidence, NOW)["status"], "stale")

    def test_old_and_future_evidence_cannot_clear_the_gate(self):
        self.assertEqual(assess_asset(self.policy, self.session, "release-a", [self.evidence()], NOW + timedelta(days=2))["status"], "stale")
        self.assertEqual(assess_asset(self.policy, self.session, "release-a", [self.evidence()], NOW - timedelta(seconds=1))["status"], "unknown")

    def test_latest_failure_overrides_success_and_conflicting_timestamps_are_unknown(self):
        success = self.evidence(time=NOW - timedelta(minutes=5))
        failure = self.evidence(JWT | {"exit_code": 1})
        self.assertEqual(assess_asset(self.policy, self.session, "release-a", [failure, success], NOW)["status"], "blocked")
        self.assertEqual(assess_asset(self.policy, self.session, "release-a", [failure, self.evidence()], NOW)["status"], "unknown")

    def test_preflight_is_not_release_evidence(self):
        library_probe = {"evidence": "local-runtime", "mode": "jose-roundtrip", "node": "v26.5.0",
                         "algorithm": "ML-DSA-65", "result": "passed", "verified": True,
                         "rejectedModified": True, "jwtBytes": 4595}
        report = preflight(self.session | {"max_transport_bytes": 4096}, library_probe)
        self.assertEqual(report["status"], "blocked")
        with self.assertRaises(InputError):
            load_evidence(report)

    def test_advisory_distinguishes_declared_observed_and_planned(self):
        result = assess_asset(self.policy, self.session, "release-a", [self.evidence()], NOW)
        advisory = {"schema_version": 1, "id": "example", "source": "https://csrc.nist.gov/pubs/ir/8547/final",
                    "algorithms": ["RS256", "ML-DSA-65"]}
        report = impact(self.policy, [self.session | result], advisory)
        self.assertEqual(report["matches"][0]["matches"], {"declared": ["RS256"], "policy_target": ["ML-DSA-65"], "observed": ["ML-DSA-65"]})

    def test_cbom_only_exports_declared_algorithms(self):
        export = cyclonedx(self.policy)
        self.assertEqual(export["specVersion"], "1.6")
        self.assertEqual([item["name"] for item in export["components"]], ["RS256"])
        component = export["components"][0]
        self.assertEqual(component["cryptoProperties"], {"assetType": "algorithm"})
        self.assertEqual(export["dependencies"][0]["dependsOn"], [component["bom-ref"]])
        self.assertNotIn("edge.example.test", json.dumps(export))

    def test_invalid_endpoint_and_duplicate_assets_rejected(self):
        self.raw["assets"][1]["host"] = "--proxy"
        with self.assertRaises(InputError):
            load_policy(self.raw)
        self.raw["assets"][1] = self.raw["assets"][0]
        with self.assertRaises(InputError):
            load_policy(self.raw)

    def test_cli_check_gate_and_scope_mismatch(self):
        # This test exercises the transport contract with a local fixture. The demo runs the real JOSE path.
        project_check = """\
import json, os
scope = {key: os.environ[f'POST_AI_{key.upper()}'] for key in ('asset', 'target', 'environment', 'release')}
print(json.dumps(scope | {'algorithm': 'ML-DSA-65', 'valid_accepted': True, 'invalid_rejected': True,
                        'legacy_accepted': True, 'transport_bytes': 4636, 'private_note': 'omit-this-marker'}))
"""
        executable = [sys.executable, str(SCRIPTS / "post_ai.py")]
        check_args = ["--policy", str(POLICY), "--asset", "session-signing", "--release", "release-a"]
        with TemporaryDirectory() as directory:
            checked = run([*executable, "run-check", *check_args, "--", sys.executable, "-c", project_check],
                          capture_output=True, text=True, check=False)
            self.assertEqual(checked.returncode, 0, checked.stderr)
            self.assertNotIn("omit-this-marker", checked.stdout)
            evidence_path = Path(directory) / "observation.json"
            evidence_path.write_text(checked.stdout)
            gated = run([*executable, "gate", "--policy", str(POLICY), "--release", "release-a", "--evidence", str(evidence_path)],
                        capture_output=True, text=True, check=False)
            self.assertEqual(gated.returncode, 0, gated.stderr)
            self.assertTrue(json.loads(gated.stdout)["gate_passed"])
            wrong = project_check.replace("scope | {", "scope | {'target': 'wrong-target', ")
            rejected = run([*executable, "run-check", *check_args, "--", sys.executable, "-c", wrong],
                           capture_output=True, text=True, check=False)
            self.assertEqual(rejected.returncode, 2, rejected.stderr)
            self.assertEqual(json.loads(rejected.stdout)["facts"]["diagnostic"], "check-context-mismatch")


class TlsTests(unittest.TestCase):
    def setUp(self):
        self.asset = load_policy(json.loads(POLICY.read_text()))["assets"]["public-edge"]
        self.verified = "CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nVerification: OK\n"

    def test_only_verified_unambiguous_tls13_group_counts(self):
        transcript = self.verified + "Negotiated TLS1.3 group: X25519MLKEM768\n"
        self.assertEqual(decide(self.asset, parse_tls(transcript, 0))[0], "verified")
        self.assertEqual(decide(self.asset, parse_tls(transcript, 1))[0], "unknown")
        self.assertEqual(decide(self.asset, parse_tls(transcript.replace("Verification: OK", "Verification error: self-signed certificate"), 0))[0], "unknown")
        self.assertEqual(decide(self.asset, parse_tls(self.verified + "Peer Temp Key: X25519, 253 bits\n", 0))[0], "blocked")
        self.assertEqual(decide(self.asset, parse_tls(transcript + "Peer Temp Key: X25519, 253 bits\n", 0))[0], "unknown")

    def test_probe_uses_only_one_configured_endpoint_and_verifies_hostname(self):
        transcript = self.verified + "Peer Temp Key: X25519MLKEM768\n"
        with patch("crypto_observe.subprocess.run", return_value=CompletedProcess([], 0, transcript)) as proc:
            observed = observe_tls(self.asset, "/trusted/openssl", 5)
        proc.assert_called_once()
        command = proc.call_args.args[0]
        self.assertEqual(command[command.index("-connect") + 1], "edge.example.test:443")
        self.assertEqual(command[command.index("-verify_hostname") + 1], "edge.example.test")
        self.assertIn("-verify_return_error", command)
        self.assertEqual(observed["algorithm"], "X25519MLKEM768")


if __name__ == "__main__":
    unittest.main()
