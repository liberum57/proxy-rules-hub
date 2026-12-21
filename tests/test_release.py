import json
import os
from pathlib import Path
import sys
import tempfile
from unittest import TestCase, mock
import contextlib
import io

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import check_public
import health


class ReleaseTests(TestCase):
    def test_private_content_detection(self):
        for text in ("a" * 8 + "-aaaa-aaaa-aaaa-" + "a" * 12, "https://example.invalid/?" + "token=xyz",
                     "person" + "@custom.invalid", "ghp_" + "PAT" * 12, "vless" + "://node",
                     "password" + ": secret_value"):
            self.assertTrue(check_public.findings(text))
        self.assertFalse(check_public.findings("apple@cn.list 123+user@users.noreply.github.com"))

    def test_rules_are_strict(self):
        body = "\n".join(f"DOMAIN,sample{i}.invalid" for i in range(16))
        self.assertEqual(len(health.listed(body, "private")), 16)
        with self.assertRaises(ValueError):
            health.listed(body + "\nMATCH,DIRECT", "private")

    @mock.patch("health.api", return_value={"archived": False, "pushed_at": "2099-01-01T00:00:00Z"})
    @mock.patch("health.audit_profiles", return_value=[])
    @mock.patch("health.audit_sizes", return_value=[])
    def test_noisy_download_is_rechecked_and_persistent_failure_recorded(self, sizes, profiles, api):
        services = json.loads((ROOT / "tests/service_domains.json").read_text("utf8"))
        def fake(item, primary_only=False):
            name, _ = item
            if name == "geoip":
                if primary_only:
                    raise TimeoutError()
                return None, "mirror"
            if name in health.GEOX_URLS:
                return None, None
            if name == "direct_domain_set":
                return set(services["domestic"]), None
            return set(services["overseas"] + services["ai"]), None
        with tempfile.TemporaryDirectory() as tmp, mock.patch("health.probe", side_effect=fake):
            for previous, persistent in [(set(), "false"), ({"geoip"}, "true")]:
                out = Path(tmp) / persistent
                with mock.patch.dict(os.environ, GITHUB_OUTPUT=str(out), GITHUB_STEP_SUMMARY=""), \
                        mock.patch("health.previous_warnings", return_value=previous), \
                        contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(health.run(), 0)
                self.assertIn("degraded=true", out.read_text("utf8"))
                self.assertIn("persistent=" + persistent, out.read_text("utf8"))
        self.assertEqual(profiles.call_count, 2)
