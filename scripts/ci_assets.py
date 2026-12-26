"""Prepare authenticated Mihomo, validated Geo data and Shadowrocket lists for tests."""
from concurrent.futures import ThreadPoolExecutor
import gzip
import hashlib
import http.client
import os
from pathlib import Path
import re
import ssl
import sys
import time
import urllib.error
import urllib.request

from build import GEOX_URLS, SHADOWROCKET_RULES_URLS

JSD_GH_RE = re.compile(r"^https://([^/]+)/gh/([^/]+/[^/@]+)@([^/]+)/(.+)$")
TRANSIENT_HTTP_CODES = {403, 408, 429, 500, 502, 503, 504}
UNAVAILABLE = 75  # Exit code for an outage, as opposed to bad data.


class HtmlInterstitialError(ValueError):
    """Raised when an HTTP 200 response unexpectedly serves an HTML WAF/error page."""


def fallback_urls(url):
    """Derive secondary mirror and GitHub raw origin URLs for jsDelivr GitHub assets."""
    m = JSD_GH_RE.match(url)
    if not m:
        return []
    host, repo, ref, path = m.groups()
    urls = []
    if host != "fastly.jsdelivr.net":
        urls.append(f"https://fastly.jsdelivr.net/gh/{repo}@{ref}/{path}")
    urls.append(f"https://raw.githubusercontent.com/{repo}/{ref}/{path}")
    return urls


def is_transient_error(exc):
    """Return True for transient CDN/edge/network errors (403/429/5xx/timeouts), False for 404/410/data errors."""
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in TRANSIENT_HTTP_CODES
    # A dropped TLS handshake is an outage. Only a rejected certificate is a security failure.
    if isinstance(getattr(exc, "reason", exc), ssl.SSLCertVerificationError):
        return False
    return isinstance(exc, (OSError, http.client.HTTPException))


def mirror_missing(exc):
    """A missing mirror may still have a working origin."""
    return isinstance(exc, urllib.error.HTTPError) and exc.code in (404, 410)


def _varint(payload, pos):
    value = 0
    for shift in range(0, 64, 7):
        if pos >= len(payload):
            break
        b = payload[pos]
        value |= (b & 127) << shift
        pos += 1
        if not b & 128:
            return value, pos
    raise ValueError("invalid protobuf length")


def validate_geo(data):
    if data.lstrip()[:64].lower().startswith((b"<!doctype html", b"<html")):
        raise HtmlInterstitialError("short or HTML Geo data")
    if len(data) < 1024 or data.lstrip().startswith(b"<"):
        raise ValueError("short or HTML Geo data")
    # GeoSiteList and GeoIPList are repeated length-delimited entry messages.
    pos, count, has_cn = 0, 0, False
    while pos < len(data):
        if data[pos] != 10:
            raise ValueError("invalid DAT entry")
        size, pos = _varint(data, pos + 1)
        end = pos + size
        if not size or end > len(data):
            raise ValueError("truncated DAT")
        has_cn |= data[pos:pos+4].upper() == b"\x0a\x02CN"
        count += 1
        pos = end
    if not has_cn or count < 10:
        raise ValueError("missing Geo entries")


def validate_rules(data):
    if data.lstrip().startswith(b"<"):
        raise HtmlInterstitialError("HTML instead of a rule list")
    lines = [line.strip() for line in data.decode("utf8").splitlines()]
    if sum(bool(line) and not line.startswith("#") for line in lines) < 5:
        raise ValueError("short rule list")


def fetch_bytes(url, timeout):
    limit = 64 * 1024 * 1024
    with urllib.request.urlopen(url, timeout=timeout) as response:
        if response.status != 200:
            raise ValueError(f"Unexpected HTTP {response.status}")
        data = response.read(limit + 1)
        if len(data) > limit:
            raise ValueError("Oversized test asset")
        length = response.headers.get("Content-Length")
        if length and int(length) != len(data):
            raise http.client.IncompleteRead(b"")
    return data


def download_core(url):
    data = fetch_bytes(url, 75)
    if hashlib.sha256(data).hexdigest() != os.environ["MIHOMO_SHA256"]:
        raise ValueError("Mihomo digest mismatch")
    return gzip.decompress(data)


def download(name):
    if name == "mihomo":
        version = os.environ["MIHOMO_VERSION"]
        url = f"https://github.com/MetaCubeX/mihomo/releases/download/{version}/mihomo-linux-amd64-v1-{version}.gz"
    else:
        url = GEOX_URLS.get(name) or SHADOWROCKET_RULES_URLS[name]
    # Retry transport errors only. Authentication, digest and format failures are fatal.
    mirrors = fallback_urls(url)
    for i, target in enumerate([url, url, *mirrors, url]):
        if i:
            time.sleep(min(2 ** i, 8))
        try:
            if name == "mihomo":
                return download_core(target)
            data = fetch_bytes(target, 25)
            (validate_geo if name in GEOX_URLS else validate_rules)(data)
            return data
        except HtmlInterstitialError:
            continue
        except Exception as exc:
            if isinstance(exc, urllib.error.HTTPError):
                exc.close()
            if target != url and mirror_missing(exc):
                continue
            if not is_transient_error(exc):
                raise
    raise TimeoutError(f"Cannot load {name} after retries")


def fetch_all(names):
    """Return every asset, or None when the network stays down. Bad digests, formats and 404s still raise."""
    with ThreadPoolExecutor() as pool:
        try:
            return dict(zip(names, pool.map(download, names)))
        except TimeoutError as exc:
            # An outage says nothing about the rules, so it must not fail the run and send mail.
            print(f"::warning::{exc}. Skipping the checks that need it.")
            return None


def prepare_shadowrocket(folder):
    """Save the lists referenced by rules.conf under their build.py keys. False means an outage."""
    assets = fetch_all(SHADOWROCKET_RULES_URLS)
    if assets is None:
        return False
    folder = Path(folder)
    folder.mkdir(exist_ok=True)
    for name, data in assets.items():
        (folder / name).write_bytes(data)
    return True


def prepare():
    root = Path(os.environ["RUNNER_TEMP"])
    env = {}
    core = fetch_all(("mihomo", "geoip", "geosite"))
    if core is not None:
        folder = root / "mihomo-data"
        folder.mkdir(exist_ok=True)
        binary = root / "mihomo"
        binary.write_bytes(core["mihomo"])
        binary.chmod(0o700)
        for name in ("geoip", "geosite"):
            (folder / f"{name}.dat").write_bytes(core[name])
        env.update({"MIHOMO_BIN": str(binary), "MIHOMO_DATA": str(folder), "REQUIRE_MIHOMO_TESTS": "1"})
    lists = root / "shadowrocket-data"
    if prepare_shadowrocket(lists):
        env.update({"SHADOWROCKET_DATA": str(lists), "REQUIRE_SHADOWROCKET_TESTS": "1"})
    with open(os.environ["GITHUB_ENV"], "a", encoding="utf8") as out:
        for key, value in env.items():
            print(f"{key}={value}", file=out)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--shadowrocket"]:
        sys.exit(0 if prepare_shadowrocket(sys.argv[2]) else UNAVAILABLE)
    prepare()
