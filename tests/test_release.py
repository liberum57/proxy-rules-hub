import os
from pathlib import Path
import ssl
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
    def test_release_requires_mihomo_and_geo_data(self, download):
        with tempfile.TemporaryDirectory() as tmp:
            env = Path(tmp) / "env"
            with mock.patch.dict(os.environ, RUNNER_TEMP=tmp, GITHUB_ENV=str(env)):
                download.side_effect = [b"core", TimeoutError()]
                with self.assertRaises(TimeoutError):
                    ci_assets.prepare()
                self.assertFalse(env.exists())
                download.side_effect = [b"core", b"geoip", b"geosite"]
                ci_assets.prepare()
                self.assertIn("REQUIRE_MIHOMO_TESTS=1", env.read_text("utf8").splitlines())
