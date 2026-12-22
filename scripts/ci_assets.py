"""Prepare authenticated Mihomo and validated Geo fixtures for CI."""
import gzip
import hashlib
import http.client
import os
from pathlib import Path
import re
import ssl
import time
import urllib.error
import urllib.request

from build import GEOX_URLS

JSD_GH_RE = re.compile(r"^https://([^/]+)/gh/([^/]+/[^/@]+)@([^/]+)/(.+)$")
TRANSIENT_HTTP_CODES = {403, 408, 429, 500, 502, 503, 504}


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
    if isinstance(getattr(exc, "reason", exc), ssl.SSLError):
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
        url = GEOX_URLS[name]
    # Retry transport errors only. Authentication, digest and format failures are fatal.
    mirrors = fallback_urls(url)
    for i, target in enumerate([url, url, *mirrors, url]):
        if i:
            time.sleep(min(2 ** i, 8))
        try:
            if name == "mihomo":
                return download_core(target)
            data = fetch_bytes(target, 25)
            validate_geo(data)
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


def prepare():
    root = Path(os.environ["RUNNER_TEMP"])
    folder = root / "mihomo-data"
    folder.mkdir(exist_ok=True)
    env = {"MIHOMO_DATA": str(folder), "REQUIRE_MIHOMO_TESTS": "1"}
    for name in ("mihomo", "geoip", "geosite"):
        payload = download(name)
        if name == "mihomo":
            binary = root / name
            binary.write_bytes(payload)
            binary.chmod(0o700)
            env["MIHOMO_BIN"] = str(binary)
        else:
            (folder / f"{name}.dat").write_bytes(payload)
    with open(os.environ["GITHUB_ENV"], "a", encoding="utf8") as out:
        for key, value in env.items():
            print(f"{key}={value}", file=out)


if __name__ == "__main__":
    prepare()
