import base64
import urllib.error
import json
import os
from pathlib import Path
import sys
from unittest import TestCase, mock
import contextlib
import io

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import audit
import check_public
import ci_assets
import health


class ReleaseTests(TestCase):
    def test_missing_lists_never_guess_a_conflicting_first_match(self):
        profile = ("DOMAIN,early.test,PROXY\n"
                   "RULE-SET,https://rules.test/a,DIRECT\n"
                   "DOMAIN-SUFFIX,cn.test,DIRECT\n"
                   "DOMAIN-SET,https://rules.test/b,PROXY\n"
                   "FINAL,PROXY\n")
        decide = audit.decisions(profile, {})
        self.assertEqual(decide("early.test"), "PROXY")
        self.assertEqual(decide("www.cn.test"), "DIRECT")
        self.assertIsNone(decide("other.test"))
        # With the first list present, missing proxy and final proxy agree.
        decide = audit.decisions(profile, {"https://rules.test/a": audit.Domains(["hit.test"])})
        self.assertEqual(decide("hit.test"), "DIRECT")
        self.assertEqual(decide("other.test"), "PROXY")
        # Missing direct ahead of a known proxy still makes that host ambiguous.
        decide = audit.decisions(profile, {"https://rules.test/b": audit.Domains(["hit.test"])})
        self.assertIsNone(decide("hit.test"))

    @mock.patch.dict(os.environ, GITHUB_EVENT_NAME="schedule", GITHUB_STEP_SUMMARY="")
    @mock.patch("health.api", return_value={"archived": False, "pushed_at": "2099-01-01T00:00:00Z"})
    @mock.patch("health.previous_warnings", return_value=set())
    def test_partial_health_keeps_known_failures_and_separates_extra_probes(self, history, api):
        services = [json.loads((ROOT / "tests" / path).read_text("utf8"))
                    for path in ("service_domains.json", "extended_domains.json")]
        domestic = set(services[0]["domestic"] + services[1]["domestic"])
        overseas = {h for s in services for group in ("overseas", "ai") for h in s[group]}

        def simulate(item, primary_only=False):
            name, url = item
            if name == "apple_cn" and partial:
                raise TimeoutError()
            if name in health.MOBILE_FILES or name in health.GEOX_URLS:
                return None, None
            if name == "private" and wrong:
                return {"DOMAIN," + wrong}, None
            if name == "direct_domain_set":
                return domestic, None
            if name == "proxy_domain_set":
                return overseas, None
            return {"DOMAIN,unused.test"}, None

        for partial, wrong, status in [(True, "", 0), (True, "www.youtube.com", 1),
                                       (True, "www.microsoft.com", 0), (False, "", 0)]:
            out = io.StringIO()
            with mock.patch("health.probe", side_effect=simulate), contextlib.redirect_stdout(out):
                self.assertEqual(health.run(), status)
            txt = out.getvalue()
            if partial:
                self.assertIn("7/8 lists", txt)
                self.assertIn("Undetermined routes", txt)
                pending = txt.split("Undetermined routes (missing lists): ")[1].splitlines()[0].split(", ")
                self.assertIn("www.icloud.com", pending)
                self.assertNotIn("chatgpt.com", pending)
                self.assertNotIn("www.bilibili.com", pending)
            else:
                self.assertIn("0 undetermined, 0 mismatches", txt)
            if wrong:
                self.assertIn(wrong + " expected PROXY, got DIRECT", txt)
        partial, wrong = False, "www.microsoft.com"
        with mock.patch.dict(os.environ, GITHUB_EVENT_NAME="workflow_dispatch"), \
                mock.patch("health.probe", side_effect=simulate), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(health.run(), 1)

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

    @mock.patch.dict(os.environ, GITHUB_EVENT_NAME="schedule")
    @mock.patch("health.api", return_value={"archived": False, "pushed_at": "2099-01-01T00:00:00Z"})
    @mock.patch("health.audit_profiles", return_value=({}, []))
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
                (set(), 0, "cdn-geoip"),
                ({"cdn-geoip"}, 0, "cdn-geoip#2"),
                ({"cdn-geoip#2"}, 0, "cdn-geoip#3"),
                ({"cdn-geoip#3"}, 1, "ongoing-cdn-geoip"),
                ({"ongoing-cdn-geoip"}, 0, "ongoing-cdn-geoip"),
                ({"other"}, 0, "cdn-geoip"),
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
            for previous, status, label in [(set(), 0, "offline-geoip"),
                                            ({"ongoing-cdn-geoip"}, 0, "offline-geoip"),
                                            ({"cdn-geoip#3"}, 1, "offline-geoip"), ({"offline-geoip"}, 1, "ongoing-offline-geoip"),
                                            ({"ongoing-offline-geoip"}, 0, "ongoing-offline-geoip")]:
                out = io.StringIO()
                with mock.patch.dict(os.environ, GITHUB_STEP_SUMMARY=""), \
                        mock.patch("health.previous_warnings", return_value=previous), \
                        contextlib.redirect_stdout(out):
                    self.assertEqual(health.run(), status)
                self.assertIn("::warning title=Resource unavailable::" + label, out.getvalue())

    @mock.patch.dict(os.environ, GITHUB_STEP_SUMMARY="", GITHUB_EVENT_NAME="schedule")
    def test_mixed_outages_recovery_and_escalation(self):
        def replay(incidents):
            previous, alerts = set(), []
            for i, names in enumerate(incidents, 1):
                out = io.StringIO()
                with mock.patch("health.previous_warnings", return_value=previous), contextlib.redirect_stdout(out):
                    limits = {n: 1 for n in names if n.startswith("missing-")}
                    limits.update({"mihomo": 0, "asn": 0})
                    if health.report("audit", [], set(names), thresholds=limits):
                        alerts.append(i)
                previous = {t for line in out.getvalue().splitlines()
                            if line.startswith("::warning title=Resource unavailable::")
                            for t in line.split("::")[-1].split(",")}
            return alerts

        cdn, down = ["cdn-ai"], ["offline-ai"]
        for pattern in ([cdn, down], [down, cdn]):
            self.assertEqual(replay(pattern * 7), [4])
        self.assertEqual(replay([cdn] * 5 + [down, down, cdn, down, down]), [4, 7])
        self.assertEqual(replay([down, down] + [cdn] * 5 + [[], down, down]), [2, 10])
        self.assertEqual(replay([cdn, ["cdn-private"]] * 6), [])
        self.assertEqual(replay([cdn + ["offline-private"]] * 8), [2, 4])
        missing = ["missing-ai"]
        self.assertEqual(replay([missing, down] * 3), [1])
        self.assertEqual(replay([missing, cdn, down, missing, [], missing]), [1, 6])
        self.assertEqual(replay([down, down, missing, cdn, missing]), [2])
        self.assertEqual(replay([cdn] * 4 + [missing, down, missing]), [4, 5])
        for name in ("geoip", "geosite", "mihomo", "asn"):
            gone = ["missing-" + name]
            self.assertEqual(replay([gone, [name], gone, [], gone]), [1, 5])
        self.assertEqual(replay([["geosite"], ["geosite"], ["missing-geosite"]]), [2])
        self.assertEqual(replay([missing, down + ["missing-private"], missing]), [1, 2])

    @mock.patch("health.api")
    @mock.patch("audit.urllib.request.urlopen")
    def test_mobile_client_urls_are_public_and_byte_exact(self, get, api):
        readme = (ROOT / "README.md").read_text("utf8")
        response = mock.MagicMock(status=200, headers={})
        get.return_value.__enter__.return_value = response
        self.assertEqual(set(health.MOBILE_URLS), {"flclash", "shadowrocket"})
        for name, url in health.MOBILE_URLS.items():
            path = health.MOBILE_FILES[name]
            self.assertIn(url, readme)
            self.assertEqual(url, f"https://raw.githubusercontent.com/{health.REPO_SLUG}/main/{path}")
            data = (ROOT / path).read_bytes()
            response.read.return_value = data
            api.reset_mock()
            with mock.patch.dict(os.environ, GH_TOKEN="dummy"):
                self.assertEqual(health.probe((name, url)), (None, None))
            req = get.call_args.args[0]
            self.assertEqual(req.full_url, url)
            self.assertFalse(req.has_header("Authorization"))
            api.assert_not_called()

            # Local builds can legitimately be ahead of the published branch.
            published = data + b"\n"
            response.read.return_value = published
            api.return_value = {"encoding": "base64", "path": path, "content": base64.encodebytes(published)}
            self.assertEqual(health.probe((name, url)), (None, None))
            api.assert_called_once_with(f"repos/{health.REPO_SLUG}/contents/{path}?ref=main")
            for bad in (data[:-1], b"\xef\xbb\xbf" + data, b"", b"wrong release"):
                response.read.return_value = bad
                with self.assertRaisesRegex(ValueError, "differs"):
                    health.probe((name, url))
            with mock.patch("health.api", side_effect=urllib.error.HTTPError(url, 404, "gone", {}, None)):
                with self.assertRaisesRegex(ValueError, "could not verify main"):
                    health.probe((name, url))

    @mock.patch.dict(os.environ, GITHUB_EVENT_NAME="schedule", GITHUB_STEP_SUMMARY="")
    @mock.patch("health.api", return_value={"archived": False, "pushed_at": "2099-01-01T00:00:00Z"})
    @mock.patch("health.audit_sizes", return_value=[])
    @mock.patch("health.audit_profiles", return_value=({}, []))
    def test_mobile_outage_is_rechecked_without_skipping_route_checks(self, profiles, sizes, api):
        def simulate(item, primary_only=False):
            name, url = item
            if name == "shadowrocket":
                if corrupt:
                    raise ValueError("content mismatch")
                if not primary_only or not recovered:
                    raise TimeoutError()
            if name in health.MOBILE_FILES or name in health.GEOX_URLS:
                return None, None
            return {"sample.invalid"}, None

        prior = {"ongoing-offline-shadowrocket"}
        for recovered, corrupt, prev, code, count in (
                (True, False, prior, 0, 2), (False, False, set(), 0, 1),
                (False, False, {"offline-shadowrocket"}, 1, 1), (False, False, prior, 0, 1),
                (False, True, prior, 1, 1)):
            out = io.StringIO()
            with mock.patch("health.previous_warnings", return_value=prev), \
                    mock.patch("health.probe", side_effect=simulate), contextlib.redirect_stdout(out):
                self.assertEqual(health.run(), code)
            self.assertIn(f"{count}/2 mobile files", out.getvalue())
            self.assertIn("8/8 lists", out.getvalue())
        self.assertEqual(profiles.call_count, 5)

    @mock.patch.dict(os.environ, GITHUB_STEP_SUMMARY="")
    def test_manual_audit_reports_unavailable_resources_immediately(self):
        for event in ("workflow_dispatch", ""):
            with mock.patch.dict(os.environ, GITHUB_EVENT_NAME=event), \
                    mock.patch("health.previous_warnings") as history, contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(health.report("audit", [], {"offline-ai"}), 1)
                self.assertEqual(health.report("audit", [], {"cdn-private"}), 1)
                self.assertEqual(health.report("audit", [], set()), 0)
                history.assert_not_called()

    @mock.patch.dict(os.environ, GITHUB_STEP_SUMMARY="", GITHUB_EVENT_NAME="schedule")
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
                                              {"id": 82, "conclusion": "timed_out"},
                                              {"id": 81, "conclusion": "failure"},
                                              {"id": 8, "conclusion": "success"},
                                              {"id": 7, "conclusion": "success"}]},
                           {"jobs": [{"name": "daily-build", "conclusion": "timed_out", "check_run_url": "checks/126"}]},
                           {"jobs": [{"name": "daily-build", "conclusion": "failure", "check_run_url": "checks/125"}]},
                           [{"title": "", "message": "setup failed"}],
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

    @mock.patch("audit.time.sleep")
    def test_mirror_404_still_tries_origin_and_bad_certificates_remain_fatal(self, sleep):
        import ssl
        url = health.GEOX_URLS["geoip"]
        missing = urllib.error.HTTPError("https://example.invalid", 404, "missing", {}, None)
        with mock.patch("audit._probe_binary_once", side_effect=[
                TimeoutError(), TimeoutError(), TimeoutError(), missing, b"ok"]):
            self.assertIn("raw.githubusercontent.com", audit.check_binary(url))
        with mock.patch("ci_assets._probe_binary_once", side_effect=[
                TimeoutError(), TimeoutError(), missing, b"ok"]):
            self.assertEqual(ci_assets.download("geoip"), b"ok")
        success = mock.MagicMock(status=200, headers={})
        success.__enter__.return_value = success
        success.read.return_value = b"example.invalid"
        with mock.patch("audit.urllib.request.urlopen", side_effect=[TimeoutError(), missing, success]):
            self.assertIn("raw.githubusercontent.com", audit.fetch_text(url, attempts=1)[1])
        with mock.patch("audit.urllib.request.urlopen", side_effect=[TimeoutError(), ssl.SSLCertVerificationError()]):
            with self.assertRaises(ssl.SSLCertVerificationError):
                audit.fetch_text(url, attempts=1)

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
            resp = request.return_value.__enter__.return_value
            resp.headers = {}
            resp.read.return_value = b"corrupt"
            with self.assertRaisesRegex(ValueError, "digest"):
                ci_assets.download_core("https://example.invalid/test.gz")
            resp.headers = {"Content-Length": "4096"}
            with self.assertRaises(ci_assets.http.client.IncompleteRead):
                ci_assets.download_core("https://example.invalid/test.gz")

    @mock.patch("ci_assets.time.sleep")
    @mock.patch("ci_assets._probe_binary_once")
    def test_ci_retries_html_without_accepting_bad_geo_or_digests(self, get, sleep):
        page = audit.HtmlInterstitialError("interstitial")
        get.side_effect = [page, page, b"verified"]
        self.assertEqual(ci_assets.download("geoip"), b"verified")
        self.assertIn("fastly.jsdelivr.net", get.call_args.args[0])
        get.side_effect = page
        with self.assertRaises(TimeoutError):
            ci_assets.download("geoip")
        get.side_effect = [page, ValueError("invalid DAT")]
        with self.assertRaisesRegex(ValueError, "invalid DAT"):
            ci_assets.download("geosite")

    @mock.patch.dict(os.environ, GITHUB_STEP_SUMMARY="", GITHUB_EVENT_NAME="schedule")
    @mock.patch("health.api", return_value={"archived": False, "pushed_at": "2099-01-01T00:00:00Z"})
    def test_missing_resources_notify_once_reset_and_never_hide_route_errors(self, api):
        previous = set()
        def probe(item, primary_only=False):
            name, url = item
            if name in missing:
                cause = urllib.error.HTTPError(url, 404, "missing", {}, None)
                raise RuntimeError("unavailable") from cause
            return (None if name in health.GEOX_URLS else {"mock.invalid"}), None

        both = {"private", "geoip"}
        for missing, code in [(both, 1), (both, 0), (both, 0), (set(), 0), (both, 1)]:
            buf = io.StringIO()
            with mock.patch("health.previous_warnings", return_value=previous), \
                    mock.patch("health.probe", side_effect=probe), \
                    mock.patch("health.audit_profiles", return_value=({}, [])), \
                    contextlib.redirect_stdout(buf):
                self.assertEqual(health.run(), code)
            previous = {item for line in buf.getvalue().splitlines()
                        if line.startswith("::warning title=Resource unavailable::")
                        for item in line.split("::")[-1].split(",")}
            self.assertEqual(previous, {"ongoing-missing-" + n for n in missing})
        with mock.patch("health.previous_warnings", return_value=previous), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(health.report("audit", ["route mismatch"], {"missing-private"},
                                           thresholds={"missing-private": 1}), 1)

    @mock.patch.dict(os.environ, GITHUB_EVENT_NAME="schedule")
    @mock.patch("health.api")
    def test_multiple_incidents_in_one_annotation(self, api):
        api.side_effect = [{"workflow_runs": [{"id": 1}]},
                           {"jobs": [{"name": "upstream-health", "check_run_url": "checks/2"}]},
                           [{"title": "Resource unavailable", "message": "ongoing-missing-geoip,cdn-ai#2"}]]
        self.assertEqual(health.previous_warnings(), {"ongoing-missing-geoip", "cdn-ai#2"})

    @mock.patch("ci_assets.download")
    def test_scheduled_missing_asset_is_reported_but_push_stays_strict(self, download):
        import tempfile
        download.side_effect = urllib.error.HTTPError("https://test.invalid", 410, "gone", {}, None)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, RUNNER_TEMP=tmp,
                GITHUB_EVENT_NAME="push", GITHUB_OUTPUT=tmp + "/output", GITHUB_ENV=tmp + "/env"):
            with self.assertRaises(urllib.error.HTTPError):
                ci_assets.prepare()
            os.environ["GITHUB_EVENT_NAME"] = "schedule"
            with contextlib.redirect_stdout(io.StringIO()):
                ci_assets.prepare()
            self.assertIn("missing-mihomo,missing-geoip,missing-geosite", (Path(tmp) / "output").read_text("utf8"))
            self.assertNotIn("REQUIRE_MIHOMO_TESTS=1", (Path(tmp) / "env").read_text("utf8"))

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
