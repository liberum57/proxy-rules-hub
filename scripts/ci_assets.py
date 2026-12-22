"""Prepare authenticated Mihomo and validated Geo fixtures for CI."""
import gzip
import hashlib
import http.client
import os
from pathlib import Path
import time
import urllib.error
import urllib.request

from audit import HtmlInterstitialError, _probe_binary_once, fallback_urls, is_transient_error, mirror_missing
from build import GEOX_URLS


def download_core(url):
    with urllib.request.urlopen(url, timeout=75) as response:
        data = response.read(64 * 1024 * 1024 + 1)
        length = response.headers.get("Content-Length") if response.headers else None
        if length and int(length) != len(data):
            raise http.client.IncompleteRead(b"")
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
            return download_core(target) if name == "mihomo" else _probe_binary_once(target)
        except HtmlInterstitialError:
            # An HTML edge challenge is not a Geo payload. Try the other sources.
            # Never apply this exception to a failed executable digest.
            if name == "mihomo":
                raise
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
    env = {"MIHOMO_DATA": str(folder)}
    unavailable = []
    for name in ("mihomo", "geoip", "geosite"):
        try:
            payload = download(name)
        except urllib.error.HTTPError as exc:
            if exc.code not in (404, 410) or os.getenv("GITHUB_EVENT_NAME") != "schedule":
                raise
            unavailable.append("missing-" + name)
            continue
        except TimeoutError:
            if os.getenv("GITHUB_EVENT_NAME") != "schedule":
                raise
            unavailable.append(name)
            continue
        if name == "mihomo":
            binary = root / name
            binary.write_bytes(payload)
            binary.chmod(0o700)
            env["MIHOMO_BIN"] = str(binary)
        else:
            (folder / f"{name}.dat").write_bytes(payload)
    if unavailable:
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf8") as out:
            print("unavailable=" + ",".join(unavailable), file=out)
        print("::warning::Native coverage incomplete. Continuing all independent checks.")
    else:
        env["REQUIRE_MIHOMO_TESTS"] = "1"
    with open(os.environ["GITHUB_ENV"], "a", encoding="utf8") as out:
        for key, value in env.items():
            print(f"{key}={value}", file=out)


if __name__ == "__main__":
    prepare()
