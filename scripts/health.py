"""Audit upstream resources, Shadowrocket routing and the files served to mobile clients."""
import base64
import concurrent.futures
import datetime as dt
import http.client
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from audit import (HtmlInterstitialError, audit_profiles, audit_sizes, check_binary, fetch_text, shadowrocket_list_urls)
from build import GEOX_URLS, MOBILE_FILES, MOBILE_URLS, REPO_SLUG, SHADOWROCKET_RULES_URLS, SHADOWROCKET_UPDATE_URL

STATE_UNKNOWN_TOKEN = "__state_unknown__"
TRANSIENT_API_CODES = {408, 429, 500, 502, 503, 504}
PRIMARY_LIMIT = 4
OFFLINE_LIMIT = 2


def api(path, attempts=3):
    headers = {"Accept": "application/vnd.github+json"}
    if os.getenv("GH_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
    # Only fixed GitHub REST paths receive the token. No token on mirror downloads.
    url = "https://api.github.com/" + path
    last_exc = None
    for attempt in range(1, attempts + 1):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=15) as res:
                return json.load(res)
        except urllib.error.HTTPError as exc:
            exc.close()
            if exc.code not in TRANSIENT_API_CODES or attempt == attempts:
                raise
            last_exc = exc
        except (OSError, http.client.HTTPException) as exc:
            if attempt == attempts:
                raise
            last_exc = exc
        time.sleep(attempt * 2)
    raise last_exc


def previous_warnings(job_name="upstream-health"):
    if os.getenv("GITHUB_EVENT_NAME") != "schedule":
        return set()
    root = "repos/" + os.getenv("GITHUB_REPOSITORY", REPO_SLUG)
    runs = api(root + "/actions/workflows/build.yml/runs?event=schedule&status=completed&per_page=10")
    for run in runs["workflow_runs"]:
        if str(run["id"]) == os.getenv("GITHUB_RUN_ID") or run.get("conclusion") == "cancelled":
            continue
        for job in api(root + "/actions/runs/" + str(run["id"]) + "/jobs")["jobs"]:
            if job["name"] == job_name and job.get("check_run_url"):
                if job.get("conclusion") in {"cancelled", "skipped", "timed_out"}:
                    break
                check_id = job["check_run_url"].rsplit("/", 1)[-1]
                annotations = api(root + "/check-runs/" + check_id + "/annotations?per_page=100")
                tokens = {token for a in annotations if a.get("title") == "Resource unavailable"
                          for token in a["message"].strip().split(",") if token}
                if STATE_UNKNOWN_TOKEN in tokens or (not tokens and job.get("conclusion") == "failure"):
                    break
                return tokens
    return set()


def parse_streak(previous, name):
    """Return (already_alerted, consecutive_count) from previous check-run annotations."""
    if "ongoing-" + name in previous:
        return True, 0
    if name in previous:
        return False, 1
    prefix = name + "#"
    best = 0
    for token in previous:
        if token.startswith(prefix) and token[len(prefix):].isdigit():
            best = max(best, int(token[len(prefix):]))
    return False, best


def network_state(previous, name):
    """Track primary downtime across mirror changes, plus consecutive total outages."""
    kind, resource = name.split("-", 1)
    primary, offline = "cdn-" + resource, "offline-" + resource
    primary_sent, primary_count = parse_streak(previous, primary)
    _, offline_count = parse_streak(previous, offline)
    # Older runs only recorded the active symptom. Reuse their last known count.
    days = max(primary_count, offline_count) + 1
    down = offline_count + 1 if kind == "offline" else 0
    if down >= OFFLINE_LIMIT:
        return ["ongoing-" + offline], f"{offline} ({down}/{OFFLINE_LIMIT})", True
    tokens = [offline] if down else []
    if primary_sent or days >= PRIMARY_LIMIT:
        alert = None if primary_sent else f"primary-{resource} ({days}/{PRIMARY_LIMIT})"
        return tokens + ["ongoing-" + primary], alert, True
    tokens.append(primary if days == 1 else f"{primary}#{days}")
    return tokens, None, False


def prior_outage(previous, name):
    """Keep a notified outage open across HTTP/transport changes until a clean probe.

    A primary-only warning may still escalate if the mirrors also fail.
    The build job uses bare resource names for exhausted retries.
    """
    resource = re.sub(r"^(?:missing|offline|cdn)-", "", name)
    for prefix in ("ongoing-missing-", "ongoing-offline-", "ongoing-"):
        token = prefix + resource
        if token in previous:
            return token
    return None


def report(summary, failed, degraded, job_name="upstream-health", notes=(), thresholds=None):
    # State lives in the previous scheduled run, not a second notification channel.
    thresholds = thresholds or {}
    previous = set()
    history_unavailable = False
    manual = os.getenv("GITHUB_EVENT_NAME") != "schedule"
    if degraded and not manual:
        try:
            previous = previous_warnings(job_name)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, http.client.HTTPException):
            history_unavailable = True
            print(f"::warning title=Resource unavailable::{STATE_UNKNOWN_TOKEN}")
            print("::warning::No previous check available after retries; deferring non-critical escalation.")
    # One compact annotation avoids losing incident state to per-step warning limits.
    tokens, triggered, ongoing_names = [], [], []
    for name in sorted(degraded):
        limit = thresholds.get(name, 2)
        prior = prior_outage(previous, name)
        if prior:
            tokens.append(prior)
            ongoing_names.append(name)
            continue
        if limit <= 0:
            notes = [*notes, f"Optional resource unavailable: {name}"]
            continue
        if manual:
            triggered.append(name)
            continue
        if history_unavailable:
            if limit == 1:
                triggered.append(name)
            continue
        if name.startswith(("cdn-", "offline-")):
            state, alert, notified = network_state(previous, name)
            tokens.extend(state)
            if alert:
                triggered.append(alert)
            elif notified:
                ongoing_names.append(name)
            continue
        _, prev_count = parse_streak(previous, name)
        count = prev_count + 1
        if count >= limit:
            tokens.append("ongoing-" + name)
            triggered.append(f"{name} ({count}/{limit})")
        else:
            tokens.append(name if count == 1 else f"{name}#{count}")
    if tokens:
        print("::warning title=Resource unavailable::" + ",".join(tokens))
    if triggered:
        failed.append("Required resource unavailable: " + ", ".join(triggered))
    if ongoing_names:
        notes = [*notes, "Already notified, still unavailable: " + ", ".join(ongoing_names)]
    for note in notes:
        print("::warning::" + note)
    print(summary)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf8") as out:
            print(summary, file=out)
            for line in [*failed, *notes]:
                print("- " + line, file=out)
    for error in failed:
        print("::error::" + error)
    return int(bool(failed))


def listed(body, name):
    entries = {s.strip() for s in body.splitlines() if s.strip() and not s.lstrip().startswith("#")}
    if name.endswith("_domain_set"):
        if len(entries) < 100 or not all(re.fullmatch(r"\.?[a-zA-Z0-9*_-]+(?:\.[a-zA-Z0-9*_-]+)*", s) for s in entries):
            raise ValueError("invalid DOMAIN-SET")
    else:
        if len(entries) < 10:
            raise ValueError("short RULE-SET")
        for s in entries:
            if name == "ai" and s.startswith("URL-REGEX,") and s[10:].strip():
                continue
            if not re.fullmatch(r"DOMAIN(?:-SUFFIX|-KEYWORD)?,[^,\s]+", s):
                raise ValueError("unsupported rule in RULE-SET")
    return entries


def check_mobile(name, url, attempts):
    # Probe the exact public client URL, without credentials or a mirror.
    text, _ = fetch_text(url, attempts=attempts, allow_fallback=False, encoding="utf-8")
    body = text.encode("utf-8")
    path = MOBILE_FILES[name]
    if body and body == Path(path).read_bytes():
        return
    # A local pre-push build or a later push may differ from the checkout.
    # Only accept a different response if GitHub independently confirms its bytes.
    try:
        data = api(f"repos/{REPO_SLUG}/contents/{path}?ref=main")
    except (OSError, ValueError, http.client.HTTPException):
        # An API error is not evidence that the public file is missing.
        raise ValueError(f"Downloaded {path} differs from the build; could not verify main") from None
    if (not body or data.get("encoding") != "base64" or data.get("path") != path
            or body != base64.b64decode(data["content"])):
        raise ValueError(f"Downloaded {path} differs from published main")


def probe(item, primary_only=False):
    name, url = item
    if name in MOBILE_FILES:
        check_mobile(name, url, attempts=1 if primary_only else 3)
        return None, None
    if name in GEOX_URLS:
        return None, check_binary(url, allow_fallback=not primary_only)
    text, warning = fetch_text(url, attempts=1 if primary_only else 3, allow_fallback=not primary_only)
    return listed(text, name), warning


def run():
    sr = Path(MOBILE_FILES["shadowrocket"]).read_text("utf8")
    js = Path(MOBILE_FILES["flclash"]).read_text("utf8")
    domains, rules = shadowrocket_list_urls(sr)
    if (len(domains), len(rules)) != (2, 6) or domains | rules != set(SHADOWROCKET_RULES_URLS.values()):
        raise ValueError("Unexpected remote lists")
    if "update-url = " + SHADOWROCKET_UPDATE_URL not in sr or not all(u in js for u in GEOX_URLS.values()):
        raise ValueError("Unexpected release URLs")
    services = json.loads(Path("tests/service_domains.json").read_text("utf8"))
    extra = json.loads(Path("tests/extended_domains.json").read_text("utf8"))
    combined = {key: services[key] + extra[key] for key in services}
    resources = {**SHADOWROCKET_RULES_URLS, **GEOX_URLS}
    repos = {re.search(r"/gh/([^/]+/[^/@]+)@", u).group(1) for u in resources.values()}
    if len(repos) < 3:
        raise ValueError("Missing upstream repositories")
    resources.update(MOBILE_URLS)
    mobile_ok = set()
    public, retry, failed, degraded, thresholds, notes = {}, [], [], set(), {}, []

    def record_success(name, url, entries):
        if name in MOBILE_FILES:
            mobile_ok.add(name)
        elif entries:
            public[url] = entries

    def record_error(name, exc):
        # Content, certificate and route failures are never suppressed.
        cause = exc.__cause__ or exc
        if isinstance(cause, urllib.error.HTTPError) and cause.code in (404, 410):
            key = "missing-" + name
            degraded.add(key)
            thresholds[key] = 1
            notes.append(f"{name}: HTTP {cause.code}")
        else:
            failed.append(f"{name}: {exc}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futures = {pool.submit(probe, item): item for item in resources.items()}
        for job in concurrent.futures.as_completed(futures):
            name, url = futures[job]
            try:
                entries, warning = job.result()
                record_success(name, url, entries)
                if warning:
                    # Fallback mirror verified healthy; only primary CDN had a transient error.
                    retry.append((name, url, True))
            except TimeoutError:
                # Primary and all fallback mirrors timed out / errored transiently.
                retry.append((name, url, False))
            except Exception as exc:
                if isinstance(exc.__cause__, HtmlInterstitialError):
                    retry.append((name, url, False))
                else:
                    record_error(name, exc)
        # Recheck the actual client URL after the other downloads finish.
        # Reuse the bounded pool. Serial retries during a widespread outage
        # could exhaust the workflow timeout before alert state was written.
        rechecks = {pool.submit(probe, (name, url), primary_only=True): (name, url, mirror_ok)
                    for name, url, mirror_ok in retry}
        for job in concurrent.futures.as_completed(rechecks):
            name, url, mirror_ok = rechecks[job]
            try:
                entries, _ = job.result()
                record_success(name, url, entries)
            except TimeoutError:
                if name in {"mmdb", "asn"}:
                    degraded.add(name)
                    thresholds[name] = 0
                else:
                    key = ("cdn-" if mirror_ok else "offline-") + name
                    degraded.add(key)
            except Exception as exc:
                record_error(name, exc)
    for repo in sorted(repos):
        try:
            info = api("repos/" + repo)
            age = dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(info["pushed_at"].replace("Z", "+00:00"))
            if info["archived"] or age.days > 180:
                notes.append("Archived or stale upstream: " + repo)
        except (OSError, KeyError, ValueError, TypeError, AttributeError, http.client.HTTPException):
            notes.append("Could not check upstream metadata: " + repo)
    notes.extend(audit_sizes(public, SHADOWROCKET_RULES_URLS))
    errors, pending = audit_profiles(public, combined)
    core = {host for hosts in services.values() for host in hosts}
    for host, error in errors.items():
        if host in core or os.getenv("GITHUB_EVENT_NAME") != "schedule":
            failed.append(error)
        else:
            notes.append("Extended check: " + error)
    if pending:
        notes.append("Undetermined routes (missing lists): " + ", ".join(pending))
    # Classification is advisory and independent of first-match decisions.
    for name in ("direct_domain_set", "proxy_domain_set"):
        entries = public.get(resources[name])
        if entries is None:
            continue
        for group, hosts in services.items():
            for host in hosts:
                labels = host.split(".")
                matched = host in entries or any("." + ".".join(labels[i:]) in entries for i in range(len(labels)))
                if matched != ((group == "domestic") == (name == "direct_domain_set")):
                    notes.append(f"{name}: upstream classification changed for {host}")
    total = sum(map(len, combined.values()))
    summary = (f"{len(public)}/8 lists, {total-len(pending)}/{total} domains checked, "
               f"{len(pending)} undetermined, {len(errors)} mismatches, "
               f"4 GeoX targets, {len(repos)} upstreams, {len(mobile_ok)}/{len(MOBILE_FILES)} mobile files. "
               f"Degraded: {', '.join(sorted(degraded)) or 'none'}.")
    return report(summary, failed, degraded, notes=notes, thresholds=thresholds)


if __name__ == "__main__":
    if sys.argv[1:] == ["--unavailable"]:
        missing = {m.strip() for m in os.environ["UNAVAILABLE"].split(",") if m.strip()}
        # CI-only Mihomo binary timeout does not affect user devices (warn-only on scheduled runs);
        # GeoIP/GeoSite outages still alert on the second consecutive daily check.
        thresholds = {"mihomo": 0, **{name: 1 for name in missing if name.startswith("missing-")}}
        sys.exit(report("Incomplete native tests. Missing " + ", ".join(sorted(missing)),
                        [], missing, job_name="daily-build", thresholds=thresholds))
    sys.exit(run())
