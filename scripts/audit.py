"""Check GeoX binary assets, public list sizes and domain decisions in Shadowrocket config."""
from pathlib import Path
import http.client
import re
import time
import urllib.error
import urllib.request

# Reference snapshot for the 8 lists actually used by Shadowrocket. Review large changes before updating.
BASELINES = {
    "private": 132,
    "steam_cn": 19,
    "microsoft_cn": 189,
    "apple_cn": 302,
    "ai": 61,
    "gfw": 4489,
    "proxy_domain_set": 27305,
    "direct_domain_set": 108681,
}

JSD_GH_RE = re.compile(r"^https://([^/]+)/gh/([^/]+/[^/@]+)@([^/]+)/(.+)$")
TRANSIENT_HTTP_CODES = {403, 408, 429, 500, 502, 503, 504}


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
    return isinstance(exc, (OSError, http.client.HTTPException))


def fetch_text(url, timeout=20, attempts=3, headers=None, allow_fallback=True):
    """Fetch UTF-8 text with retry; cross-check secondary mirrors on transient CDN 403/5xx flakes."""
    req_headers = {"User-Agent": "proxy-rules-hub-healthcheck/3.0"}
    if headers:
        req_headers.update(headers)

    def _fetch_once(target):
        last_exc = None
        for attempt in range(1, attempts + 1):
            try:
                req = urllib.request.Request(target, headers=req_headers, method="GET")
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    if r.status != 200:
                        raise ValueError(f"HTTP {r.status} for {target}")
                    return r.read().decode("utf-8", "ignore")
            except Exception as exc:
                if isinstance(exc, urllib.error.HTTPError):
                    exc.close()
                    if exc.code in (404, 410):
                        raise
                last_exc = exc
                if attempt < attempts:
                    time.sleep(attempt * 2)
        raise last_exc

    try:
        return _fetch_once(url), None
    except Exception as primary_exc:
        if allow_fallback and is_transient_error(primary_exc):
            for alt in fallback_urls(url):
                try:
                    body = _fetch_once(alt)
                    warn = f"Primary CDN transient error for {url} ({primary_exc}); verified healthy via fallback {alt}"
                    return body, warn
                except Exception:
                    continue
        raise RuntimeError(f"Failed {url} after {attempts} attempts: {primary_exc}") from primary_exc


def _probe_binary_once(url, timeout=15):
    headers = {"User-Agent": "proxy-rules-hub-healthcheck/3.0"}
    probes = [
        ("HEAD", headers),
        ("GET", {**headers, "Range": "bytes=0-255"}),
        ("GET", headers),
        ("GET", headers),
    ]
    for index, (method, request_headers) in enumerate(probes):
        try:
            req = urllib.request.Request(url, headers=request_headers, method=method)
            with urllib.request.urlopen(req, timeout=timeout) as response:
                if method == "HEAD":
                    if response.status == 200 and int(response.headers.get("Content-Length") or 0) >= 100:
                        return
                    continue
                if response.status not in (200, 206):
                    raise ValueError(f"HTTP {response.status}")
                sample = response.read(256)
                if len(sample) < 100:
                    raise ValueError(f"short payload ({len(sample)} bytes)")
                if sample.lstrip().startswith(b"<"):
                    raise ValueError("unexpected HTML/XML payload")
                print(f"Verified via GET after HEAD fallback: {url}")
                return
        except (OSError, ValueError, http.client.HTTPException) as exc:
            if isinstance(exc, urllib.error.HTTPError):
                exc.close()
                if exc.code in (404, 410):
                    raise
            if index == len(probes) - 1:
                raise
            time.sleep(2 ** index)


def check_binary(url, timeout=15):
    """Verify binary GeoX assets with bounded GET fallback and secondary mirror confirmation on transient CDN errors."""
    try:
        _probe_binary_once(url, timeout=timeout)
        return None
    except Exception as primary_exc:
        if is_transient_error(primary_exc):
            for alt in fallback_urls(url):
                try:
                    _probe_binary_once(alt, timeout=timeout)
                    return f"Primary CDN transient error for {url} ({primary_exc}); verified healthy via fallback {alt}"
                except Exception:
                    continue
        raise RuntimeError(f"Binary check failed for {url}: {primary_exc}") from primary_exc


def audit_sizes(public_lists, sources):
    failures = []
    for name, expected in BASELINES.items():
        url = sources[name]
        if url not in public_lists:
            failures.append(f"Missing public list: {name}")
            continue
        actual = len(public_lists[url])
        if abs(actual - expected) > max(10, expected * 0.35):
            failures.append(f"Review {name} size: baseline {expected}, current {actual}")
    return failures


class Domains:
    def __init__(self, lines):
        self.exact, self.suffix, self.keywords = set(), set(), set()
        for line in lines:
            kind, sep, name = line.lower().partition(",")
            if not sep:
                (self.suffix if kind.startswith(".") else self.exact).add(kind.lstrip("."))
            elif kind == "domain":
                self.exact.add(name)
            elif kind == "domain-suffix":
                self.suffix.add(name)
            elif kind == "domain-keyword":
                self.keywords.add(name)
            # URL regexes require a request URL and cannot be decided by DNS alone.

    def matches(self, host):
        labels = host.split(".")
        return (
            host in self.exact
            or any(".".join(labels[i:]) in self.suffix for i in range(len(labels)))
            or any(k in host for k in self.keywords)
        )


def decisions(profile, lists):
    rules = []
    final = None
    for line in profile.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        fields = [f.strip() for f in s.split(",")]
        kind = fields[0]
        if kind in ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"):
            rules.append((Domains([",".join(fields[:2])]), fields[2]))
        elif kind in ("RULE-SET", "DOMAIN-SET"):
            rules.append((lists[fields[1]], fields[2]))
        elif kind == "FINAL":
            final = fields[1]
    if final != "PROXY":
        raise ValueError("Expected FINAL,PROXY")
    return lambda host: next((action for domains, action in rules if domains.matches(host)), final)


def audit_profiles(public_lists, services, dist=Path("dist")):
    tables = {url: Domains(lines) for url, lines in public_lists.items()}
    failures = []
    rel = "shadowrocket/rules.conf"
    decide = decisions((dist / rel).read_text("utf8"), tables)
    for category, hosts in services.items():
        expected = "DIRECT" if category == "domestic" else "PROXY"
        for host in hosts:
            actual = decide(host)
            if actual != expected:
                failures.append(f"{rel}: {host} expected {expected}, got {actual}")
    return failures
