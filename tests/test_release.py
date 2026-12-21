import json
import os
from pathlib import Path
import sys
from unittest import TestCase, mock
import contextlib
import io

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import check_public
import ci_assets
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
        # Primary CDN flaked while fallback mirror succeeded -> waits 4 consecutive days before alerting once.
        def fake_mirror_ok(item, primary_only=False):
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
        with mock.patch("health.probe", side_effect=fake_mirror_ok):
            for previous, status, label in [
                (set(), 0, "geoip"),
                ({"geoip"}, 0, "geoip#2"),
                ({"geoip#2"}, 0, "geoip#3"),
                ({"geoip#3"}, 1, "ongoing-geoip"),
                ({"ongoing-geoip"}, 0, "ongoing-geoip"),
                ({"other"}, 0, "geoip"),
            ]:
                out = io.StringIO()
                with mock.patch.dict(os.environ, GITHUB_STEP_SUMMARY=""), \
                        mock.patch("health.previous_warnings", return_value=previous), \
                        contextlib.redirect_stdout(out):
                    self.assertEqual(health.run(), status)
                self.assertIn("::warning title=Resource unavailable::" + label, out.getvalue())
        self.assertEqual(profiles.call_count, 6)

        # Total outage (primary + all fallback mirrors fail) -> alerts on day 2 once, then silences.
        def fake_all_dead(item, primary_only=False):
            name, _ = item
            if name == "geoip":
                raise TimeoutError()
            return fake_mirror_ok(item, primary_only=primary_only)
        with mock.patch("health.probe", side_effect=fake_all_dead):
            for previous, status, label in [(set(), 0, "geoip"), ({"geoip"}, 1, "ongoing-geoip"),
                                            ({"ongoing-geoip"}, 0, "ongoing-geoip")]:
                out = io.StringIO()
                with mock.patch.dict(os.environ, GITHUB_STEP_SUMMARY=""), \
                        mock.patch("health.previous_warnings", return_value=previous), \
                        contextlib.redirect_stdout(out):
                    self.assertEqual(health.run(), status)
                self.assertIn("::warning title=Resource unavailable::" + label, out.getvalue())

    @mock.patch.dict(os.environ, GITHUB_STEP_SUMMARY="")
    def test_only_actionable_failures_trigger_notifications(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(health.report("audit", [], set(), notes=["size changed", "metadata timeout"]), 0)
            self.assertEqual(health.report("audit", ["AI traffic went direct"], set()), 1)
            with mock.patch("health.previous_warnings", return_value={"ongoing-geoip"}):
                self.assertEqual(health.report("audit", ["invalid TLS"], {"geoip"}), 1)
                self.assertEqual(health.report("audit", [], {"geosite"}), 0)
            # CI-only test binary timeout (threshold 0) warns without failing scheduled runs.
            with mock.patch("health.previous_warnings", return_value={"mihomo"}):
                self.assertEqual(health.report("audit", [], {"mihomo"}, thresholds={"mihomo": 0}), 0)
            # GitHub API failure emits transparent state marker and defers escalation (no duplicate emails).
            buf = io.StringIO()
            with mock.patch("health.previous_warnings", side_effect=OSError("502")), contextlib.redirect_stdout(buf):
                self.assertEqual(health.report("audit", [], {"geoip"}), 0)
            self.assertIn("::warning title=Resource unavailable::" + health.STATE_UNKNOWN_TOKEN, buf.getvalue())

    @mock.patch.dict(os.environ, GITHUB_EVENT_NAME="schedule", GITHUB_RUN_ID="10")
    @mock.patch("health.api")
    def test_previous_annotations_use_check_url_and_correct_job(self, api):
        api.side_effect = [{"workflow_runs": [{"id": 10, "conclusion": "in_progress"},
                                              {"id": 9, "conclusion": "cancelled"},
                                              {"id": 8, "conclusion": "success"},
                                              {"id": 7, "conclusion": "success"}]},
                           {"jobs": [{"name": "daily-build",
                                      "check_run_url": "https://api.github.com/check-runs/124"}]},
                           [{"title": "Resource unavailable", "message": health.STATE_UNKNOWN_TOKEN}],
                           {"jobs": [{"name": "guard-tests"}, {"name": "daily-build",
                                      "check_run_url": "https://api.github.com/check-runs/123"}]},
                           [{"title": "Resource unavailable", "message": "mihomo"},
                            {"title": "Other warning", "message": "geoip"}]]
        self.assertEqual(health.previous_warnings("daily-build"), {"mihomo"})
        self.assertIn("/check-runs/123/", api.call_args.args[0])

    @mock.patch("health.time.sleep")
    def test_health_api_retries_transient_http_errors(self, sleep):
        import urllib.error

        ok_cm = mock.MagicMock()
        ok_cm.__enter__.return_value = ok_cm
        err_502 = urllib.error.HTTPError("https://api.github.com/test", 502, "Bad Gateway", {}, None)
        with mock.patch("health.urllib.request.urlopen", side_effect=[err_502, ok_cm]) as mock_open, \
                mock.patch("health.json.load", return_value={"ok": True}):
            self.assertEqual(health.api("test"), {"ok": True})
            self.assertEqual(mock_open.call_count, 2)

    @mock.patch("ci_assets.time.sleep")
    @mock.patch("ci_assets._probe_binary_once")
    def test_asset_retry_and_integrity(self, get, sleep):
        get.side_effect = [TimeoutError(), TimeoutError(), b"verified"]
        self.assertEqual(ci_assets.download("geoip"), b"verified")
        self.assertEqual(get.call_count, 3)
        get.side_effect = ValueError("bad data")
        with self.assertRaises(ValueError):
            ci_assets.download("geosite")
        self.assertEqual(get.call_count, 4)
        with mock.patch("ci_assets.urllib.request.urlopen") as request, \
                mock.patch.dict(os.environ, MIHOMO_SHA256="0" * 64):
            request.return_value.__enter__.return_value.read.return_value = b"corrupt"
            with self.assertRaisesRegex(ValueError, "digest"):
                ci_assets.download_core("https://example.invalid/test.gz")

    @mock.patch("ci_assets.download", side_effect=TimeoutError())
    def test_release_never_skips_native_coverage(self, download):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, RUNNER_TEMP=tmp,
                GITHUB_EVENT_NAME="push", GITHUB_OUTPUT=tmp + "/output", GITHUB_ENV=tmp + "/env"):
            with self.assertRaises(TimeoutError):
                ci_assets.prepare()
            os.environ["GITHUB_EVENT_NAME"] = "schedule"
            with contextlib.redirect_stdout(io.StringIO()):
                ci_assets.prepare()
            self.assertIn("unavailable=mihomo,geoip,geosite", (Path(tmp) / "output").read_text("utf8"))
            self.assertNotIn("REQUIRE_MIHOMO_TESTS=1", (Path(tmp) / "env").read_text("utf8"))
