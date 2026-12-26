import contextlib
import io
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
from unittest import TestCase, mock
import urllib.error

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import check_public
import ci_assets


class ReleaseTests(TestCase):
    def test_private_content_detection(self):
        for text in ("a" * 8 + "-aaaa-aaaa-aaaa-" + "a" * 12, "https://example.invalid/?" + "token=xyz",
                     "person" + "@custom.invalid", "ghp_" + "PAT" * 12, "vless" + "://node",
                     "password" + ": secret_value"):
            self.assertTrue(check_public.findings(text))
        self.assertFalse(check_public.findings("apple@cn.list 123+user@users.noreply.github.com"))
        trailer = "Co-Authored-By: Claude <noreply" + "@anthropic.com>"
        self.assertFalse(check_public.findings(trailer))
        self.assertTrue(check_public.findings(trailer.replace("noreply", "person")))

    def test_pushed_commit_messages_are_scanned(self):
        with tempfile.TemporaryDirectory() as tmp:
            def git(*args):
                identity = ["-c", "user.name=t", "-c", "user.email=1+t@users.noreply.github.com"]
                return subprocess.check_output(["git", "-C", tmp, *identity, *args], text=True).strip()

            def scan(base, head):
                return subprocess.run([sys.executable, "-B", str(ROOT / "scripts/check_public.py"),
                                       "--base", base, "--head", head], cwd=tmp, capture_output=True).returncode

            git("init", "-q")
            oids = []
            for message in ("clean", "contact person" + "@custom.invalid", "clean again"):
                git("commit", "-q", "--no-verify", "--allow-empty", "-m", message)
                oids.append(git("rev-parse", "HEAD"))
            # The pushed commit need not be HEAD, and a first push has no remote commit.
            self.assertEqual(scan("0" * 40, oids[0]), 0)
            self.assertEqual(scan(oids[0], oids[1]), 1)
            self.assertEqual(scan(oids[1], oids[2]), 0)
            self.assertEqual(scan("0" * 40, oids[2]), 1)
        hook = (ROOT / ".githooks/pre-push").read_text("utf8")
        self.assertIn('check_public.py --base "$old_oid" --head "$oid"', hook)

    @mock.patch("ci_assets.time.sleep")
    @mock.patch("ci_assets.fetch_bytes")
    def test_geo_download_retry_and_integrity(self, fetch, sleep):
        valid = (b"\x0a\x68\x0a\x02CN" + bytes(100)) * 10
        missing = urllib.error.HTTPError("https://example.invalid", 404, "missing", {}, None)
        fetch.side_effect = [TimeoutError(), b"<html>error", missing, valid]
        self.assertEqual(ci_assets.download("geoip"), valid)
        self.assertIn("fastly.jsdelivr.net", fetch.call_args_list[2].args[0])
        self.assertIn("raw.githubusercontent.com", fetch.call_args.args[0])
        fetch.side_effect = [b"<html>error"] * 5
        with self.assertRaises(TimeoutError):
            ci_assets.download("geoip")
        for data in (b"short", bytes(2048), valid + b"\x0a\x7f"):
            fetch.side_effect = [data]
            with self.assertRaises(ValueError):
                ci_assets.download("geosite")
        rules = b"# list\n" + b"DOMAIN,a.test\n" * 5
        fetch.side_effect = [b"<html>error", rules]
        self.assertEqual(ci_assets.download("gfw"), rules)
        fetch.side_effect = [b"# list\n"]
        with self.assertRaises(ValueError):
            ci_assets.download("gfw")
        fetch.side_effect = ssl.SSLCertVerificationError()
        with self.assertRaises(ssl.SSLCertVerificationError):
            ci_assets.download("geoip")

    @mock.patch("ci_assets.urllib.request.urlopen")
    @mock.patch.dict(os.environ, MIHOMO_SHA256="0" * 64)
    def test_core_rejects_bad_digest_and_truncation(self, request):
        response = request.return_value.__enter__.return_value
        response.status = 200
        response.headers = {}
        response.read.return_value = b"corrupt"
        with self.assertRaisesRegex(ValueError, "digest"):
            ci_assets.download_core("https://example.invalid/test.gz")
        response.headers = {"Content-Length": "4096"}
        with self.assertRaises(ci_assets.http.client.IncompleteRead):
            ci_assets.download_core("https://example.invalid/test.gz")

    @mock.patch("ci_assets.download")
    def test_outages_skip_checks_but_bad_data_fails(self, download):
        core, lists = ("mihomo", "geoip", "geosite"), tuple(ci_assets.SHADOWROCKET_RULES_URLS)

        def prepare(errors):
            def fake(name):
                if name in errors:
                    raise errors[name]
                return name.encode()
            download.side_effect = fake
            with tempfile.TemporaryDirectory() as tmp:
                env = Path(tmp) / "env"
                with mock.patch.dict(os.environ, RUNNER_TEMP=tmp, GITHUB_ENV=str(env)), \
                        contextlib.redirect_stdout(io.StringIO()) as output:
                    ci_assets.prepare()
                required = {line.split("=")[0] for line in env.read_text("utf8").splitlines() if "REQUIRE" in line}
                saved = {p.name for p in Path(tmp).rglob("*") if p.is_file()} - {"env"}
                return required, saved, output.getvalue().count("::warning::")

        self.assertEqual(prepare({}), ({"REQUIRE_MIHOMO_TESTS", "REQUIRE_SHADOWROCKET_TESTS"},
                                       {"mihomo", "geoip.dat", "geosite.dat", *lists}, 0))
        self.assertEqual(prepare({"geosite": TimeoutError()}), ({"REQUIRE_SHADOWROCKET_TESTS"}, set(lists), 1))
        self.assertEqual(prepare({"gfw": TimeoutError()}),
                         ({"REQUIRE_MIHOMO_TESTS"}, {"mihomo", "geoip.dat", "geosite.dat"}, 1))
        self.assertEqual(prepare(dict.fromkeys(core + lists, TimeoutError())), (set(), set(), 2))
        for name in ("mihomo", "gfw"):
            with self.subTest(bad=name), self.assertRaises(ValueError):
                prepare({name: ValueError("bad data")})

    def test_only_rejected_certificates_are_fatal_tls_errors(self):
        for error, transient in [(ssl.SSLEOFError(), True), (ssl.SSLCertVerificationError(), False)]:
            self.assertEqual(ci_assets.is_transient_error(error), transient)
            self.assertEqual(ci_assets.is_transient_error(urllib.error.URLError(error)), transient)
