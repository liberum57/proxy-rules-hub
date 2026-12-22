"""Check GeoX binary assets, public list sizes and domain decisions in Shadowrocket config."""
from pathlib import Path
import http.client
import json
import re
import time
import ssl
import urllib.error
import urllib.request

import build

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


class HtmlInterstitialError(ValueError):
    """Raised when an HTTP 200 response unexpectedly serves an HTML WAF/error page."""


def load_services():
    """Share the same custom direct probes across Mihomo and Shadowrocket."""
    tests = Path(__file__).resolve().parents[1] / "tests"
    core = json.loads((tests / "service_domains.json").read_text("utf8"))
    extra = json.loads((tests / "extended_domains.json").read_text("utf8"))
    known = set(core["domestic"] + extra["domestic"])
    direct = build.parse_custom_yaml(build.CUSTOM_YAML)["direct_domains"]
    extra["domestic"].extend(host for host in direct if host not in known)
    return core, extra


def _looks_like_html_bytes(data):
    prefix = data.lstrip()[:64].lower()
    return prefix.startswith((b"<!doctype html", b"<html"))


def _looks_like_html_text(text):
    prefix = text.lstrip()[:64].lower()
    return prefix.startswith(("<!doctype html", "<html"))


def shadowrocket_list_urls(profile):
    """Collect list references only. General.update-url names a whole profile."""
    domains, rules = set(), set()
    section = ""
    for raw in profile.splitlines():
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            section = line.lower()
            continue
        if section != "[rule]":
            continue
        fields = [part.strip() for part in line.split(",")]
        kind = fields[0].upper()
        if kind not in ("DOMAIN-SET", "RULE-SET"):
            continue
        if len(fields) < 3 or not fields[1].startswith("https://") or not fields[2]:
            raise ValueError("Invalid Shadowrocket list reference")
        (domains if kind == "DOMAIN-SET" else rules).add(fields[1])
    return domains, rules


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
    """Only a missing client URL proves the actual resource has disappeared."""
    return isinstance(exc, urllib.error.HTTPError) and exc.code in (404, 410)


def fetch_text(url, timeout=20, attempts=3, headers=None, allow_fallback=True, *, encoding="utf-8-sig"):
    """Fetch UTF-8 text with retry; cross-check secondary mirrors on transient CDN 403/5xx flakes."""
    req_headers = {"User-Agent": "proxy-rules-hub-healthcheck/3.0"}
    if headers:
        req_headers.update(headers)

    def _fetch_once(target):
        last_exc = None
        # Each mirror is a separate fallback. Leave time for the final primary
        # recheck and state reporting if all twelve resources fail together.
        budget = attempts if target == url else 1
        for attempt in range(1, budget + 1):
            try:
                req = urllib.request.Request(target, headers=req_headers, method="GET")
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    if r.status != 200:
                        raise ValueError(f"HTTP {r.status} for {target}")
                    data = r.read(12 * 1024 * 1024 + 1)
                    if len(data) > 12 * 1024 * 1024:
                        raise ValueError("oversized text resource")
                    length = r.headers.get("Content-Length")
                    if length and int(length) != len(data):
                        raise http.client.IncompleteRead(b"")
                    text = data.decode(encoding)
                    if _looks_like_html_text(text):
                        raise HtmlInterstitialError("unexpected HTML response")
                    return text
            except Exception as exc:
                if isinstance(exc, urllib.error.HTTPError):
                    exc.close()
                    if exc.code in (404, 410):
                        raise
                if not is_transient_error(exc):
                    raise
                last_exc = exc
                if attempt < budget:
                    time.sleep(attempt * 2)
        raise last_exc

    try:
        return _fetch_once(url), None
    except Exception as primary_exc:
        mirrors = fallback_urls(url)
        html = isinstance(primary_exc, HtmlInterstitialError)
        if html and not allow_fallback:
            raise TimeoutError(f"Primary CDN returned HTML page for {url}") from primary_exc
        if allow_fallback and (html or is_transient_error(primary_exc)):
            for alt in mirrors:
                try:
                    body = _fetch_once(alt)
                    return body, f"Primary CDN unavailable for {url}, verified via fallback {alt}"
                except Exception as exc:
                    if not (isinstance(exc, HtmlInterstitialError) or is_transient_error(exc) or mirror_missing(exc)):
                        raise
        if is_transient_error(primary_exc):
            raise TimeoutError(f"Sources unavailable for {url}") from primary_exc
        raise RuntimeError(f"Failed {url} after {attempts} attempts: {primary_exc}") from primary_exc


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


def validate_geo(url, data):
    if _looks_like_html_bytes(data):
        raise HtmlInterstitialError("short or HTML Geo data")
    if len(data) < 1024 or data.lstrip().startswith(b"<"):
        raise ValueError("short or HTML Geo data")
    if url.lower().endswith(".mmdb"):
        if b"\xab\xcd\xefMaxMind.com" not in data[-131072:]:
            raise ValueError("missing MMDB metadata")
        return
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


def _probe_binary_once(url, timeout=25):
    request = urllib.request.Request(url, headers={"User-Agent": "proxy-rules-hub-healthcheck/4"})
    with urllib.request.urlopen(request, timeout=timeout) as r:
        if r.status != 200:
            raise ValueError(f"unexpected HTTP {r.status}")
        data = r.read(64 * 1024 * 1024 + 1)
        if len(data) > 64 * 1024 * 1024:
            raise ValueError("oversized Geo data")
        if r.headers.get("Content-Length") and int(r.headers["Content-Length"]) != len(data):
            raise http.client.IncompleteRead(b"")
        validate_geo(url, data)
        return data


def check_binary(url, timeout=25, allow_fallback=True):
    mirrors = fallback_urls(url)
    targets = [url] + (mirrors if allow_fallback else [])
    primary_html_exc = None
    for target in targets:
        for attempt in range(3 if target == url and allow_fallback else 1):
            try:
                _probe_binary_once(target, timeout)
                return None if target == url else f"Primary CDN unavailable for {url}, verified via {target}"
            except Exception as exc:
                if isinstance(exc, urllib.error.HTTPError):
                    exc.close()
                if target != url and mirror_missing(exc):
                    break
                if isinstance(exc, HtmlInterstitialError) and mirrors:
                    if not allow_fallback:
                        raise TimeoutError(f"Primary CDN returned HTML page for {url}") from exc
                    primary_html_exc = primary_html_exc or exc
                    break
                if not is_transient_error(exc):
                    raise RuntimeError(f"Binary check failed for {target}: {exc}") from exc
                if attempt < 2 and target == url and allow_fallback:
                    time.sleep(2 ** attempt)
    if primary_html_exc is not None:
        raise RuntimeError(f"Binary check failed for {url}: {primary_html_exc}") from primary_html_exc
    raise TimeoutError(f"Geo sources unavailable for {url}")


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
            rules.append((lists.get(fields[1]), fields[2]))
        elif kind == "FINAL":
            final = fields[1]
    if final != "PROXY":
        raise ValueError("Expected FINAL,PROXY")

    def decide(host):
        # A missing list could match or pass through. Stop at the first known
        # match, retaining all earlier possible winners. Never assume an empty list.
        possible = set()
        for domains, action in rules:
            if domains is None:
                possible.add(action)
            elif domains.matches(host):
                possible.add(action)
                break
        else:
            possible.add(final)
        return possible.pop() if len(possible) == 1 else None

    return decide


def audit_profiles(public_lists, services, dist=Path("dist")):
    tables = {url: Domains(lines) for url, lines in public_lists.items()}
    failures, pending = {}, []
    rel = "shadowrocket/rules.conf"
    decide = decisions((dist / rel).read_text("utf8"), tables)
    for category, hosts in services.items():
        expected = "DIRECT" if category == "domestic" else "PROXY"
        for host in hosts:
            actual = decide(host)
            if actual is None:
                pending.append(host)
            elif actual != expected:
                failures[host] = f"{rel}: {host} expected {expected}, got {actual}"
    return failures, pending
