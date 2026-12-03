import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCAN = ROOT / "skills/pqc-review/scripts/review.py"


def scan(path):
    output = subprocess.check_output([sys.executable, str(SCAN), str(path)], text=True)
    return json.loads(output)


class ReviewTests(unittest.TestCase):
    def test_vercel_separates_pin_deployment_and_token_budget(self):
        result = scan(ROOT / "samples/vercel-jwt")
        self.assertEqual(result["scan_issues"], [])
        checks = {check["component"]: check for check in result["apps"][0]["checks"]}
        self.assertEqual(checks["jose"]["dependency"]["version"], "6.1.3")
        self.assertEqual(checks["jose"]["status"], "documented-support")
        self.assertEqual(checks["node-webcrypto"]["status"], "change-required")
        self.assertEqual(checks["vercel-runtime"]["status"], "needs-deployment-evidence")
        self.assertEqual(checks["vercel-runtime"]["requested_node"], "24.x")
        self.assertEqual(checks["jwt-transport"]["signature_chars"]["ML-DSA-65"], 4412)

    def test_cloudflare_named_environment_replaces_flags(self):
        result = scan(ROOT / "samples/cloudflare-jwt")
        self.assertEqual(result["scan_issues"], [])
        checks = result["apps"][0]["checks"]
        jose = next(check for check in checks if check["component"] == "jose")
        self.assertEqual(jose["dependency"]["file"], "pnpm-lock.yaml")
        workers = {check["scope"]: check["status"] for check in checks if check["component"] == "workers-webcrypto"}
        self.assertEqual(workers, {"default": "documented-support", "preview": "documented-support", "production": "change-required"})
        self.assertIn("remote-jwks", {finding["signal"] for finding in result["findings"]})
        allowlist = next(finding for finding in result["findings"] if finding["signal"] == "jwt-algorithm-allowlist")
        self.assertEqual(allowlist["algorithms"], ["RS256"])

    def test_opaque_tokens_and_hmac_have_no_public_key_migration_checks(self):
        result = scan(ROOT / "samples/random-token")
        self.assertEqual(result["apps"][0]["checks"], [])
        self.assertEqual({row["signal"] for row in result["findings"]}, {"secure-random", "symmetric-hmac"})

    def test_pnpm_workspace_uses_the_app_importer(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            app = root / "apps/api"
            app.mkdir(parents=True)
            (app / "package.json").write_text('{"dependencies":{"jose":"^6.0.0"}}')
            (app / "token.ts").write_text('const algorithm = "RS256";\n')
            (root / "pnpm-lock.yaml").write_text("""\
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      jose:
        specifier: ^6.1.0
        version: 6.1.3
  apps/api:
    dependencies:
      jose:
        specifier: ^6.0.0
        version: 6.0.13
""")
            check = scan(root)["apps"][0]["checks"][0]
            self.assertEqual(check["dependency"]["version"], "6.0.13")
            self.assertEqual(check["status"], "change-required")

    def test_source_output_excludes_secret_values_and_skips_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "project"
            root.mkdir()
            (root / "app.mjs").write_text('const secret = "fixture-marker"; const alg = "RS256";')
            (root / ".env").write_text('SECRET=fixture-marker')
            outside = root.parent / "outside.mjs"
            outside.write_text('const alg = "RS256";')
            (root / "linked.mjs").symlink_to(outside)
            (root / "node_modules").mkdir()
            (root / "node_modules/ignored.mjs").write_text('const alg = "RS256";')
            result = scan(root)
            self.assertEqual([row["file"] for row in result["findings"]], ["app.mjs"])
            self.assertNotIn("fixture-marker", json.dumps(result))


if __name__ == "__main__":
    unittest.main()
