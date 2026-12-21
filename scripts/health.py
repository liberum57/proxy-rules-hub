"""Weekly checks. Route decisions use the actual eight lists, including fallback responses."""
import concurrent.futures
import datetime as dt
import json
import os
import re
import sys
import urllib.request
from pathlib import Path

from audit import (audit_profiles, audit_sizes, check_binary, fetch_text, shadowrocket_list_urls)
from build import GEOX_URLS, SHADOWROCKET_RULES_URLS, SHADOWROCKET_UPDATE_URL


def api(path):
    headers = {"Accept": "application/vnd.github+json"}
    if os.getenv("GH_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
    # Only fixed GitHub REST paths receive the token. No token on mirror downloads.
    req = urllib.request.Request("https://api.github.com/" + path, headers=headers)
    with urllib.request.urlopen(req, timeout=15) as res:
        return json.load(res)


def previous_warnings():
    if os.getenv("GITHUB_EVENT_NAME") != "schedule":
        return set()
    root = "repos/liberum57/proxy-rules-hub"
    runs = api(root + "/actions/workflows/build.yml/runs?event=schedule&status=completed&per_page=1")
    for run in runs["workflow_runs"]:
        for job in api(root + "/actions/runs/" + str(run["id"]) + "/jobs")["jobs"]:
            if job["name"] == "upstream-health":
                annotations = api(root + "/check-runs/" + str(job["id"]) + "/annotations?per_page=100")
                return {a["message"].strip() for a in annotations if a.get("title") == "Resource unavailable"}
    return set()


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


def probe(item, primary_only=False):
    name, url = item
    if name in GEOX_URLS:
        return None, check_binary(url, allow_fallback=not primary_only)
    text, warning = fetch_text(url, attempts=1 if primary_only else 3, allow_fallback=not primary_only)
    return listed(text, name), warning


def run():
    sr = Path("dist/shadowrocket/rules.conf").read_text("utf8")
    js = Path("dist/clash-verge/Script.js").read_text("utf8")
    domains, rules = shadowrocket_list_urls(sr)
    if (len(domains), len(rules)) != (2, 6) or domains | rules != set(SHADOWROCKET_RULES_URLS.values()):
        raise ValueError("Unexpected remote lists")
    if "update-url = " + SHADOWROCKET_UPDATE_URL not in sr or not all(u in js for u in GEOX_URLS.values()):
        raise ValueError("Unexpected release URLs")
    services = json.loads(Path("tests/service_domains.json").read_text("utf8"))
    resources = {**SHADOWROCKET_RULES_URLS, **GEOX_URLS}
    repos = {re.search(r"/gh/([^/]+/[^/@]+)@", u).group(1) for u in resources.values()}
    if len(repos) < 3:
        raise ValueError("Missing upstream repositories")
    public, retry, failed, degraded = {}, [], [], set()
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futures = {pool.submit(probe, item): item for item in resources.items()}
        for job in concurrent.futures.as_completed(futures):
            name, url = futures[job]
            try:
                entries, warning = job.result()
                if entries:
                    public[url] = entries
                if warning:
                    retry.append((name, url))
            except TimeoutError:
                retry.append((name, url))
            except Exception as exc:
                failed.append(f"{name}: {exc}")
        # Recheck the actual client URL after the other downloads finish.
        for item in retry:
            name, url = item
            try:
                entries, _ = probe(item, primary_only=True)
                if entries:
                    public[url] = entries
            except TimeoutError:
                degraded.add(name)
            except Exception as exc:
                failed.append(f"{name}: {exc}")
    for repo in sorted(repos):
        try:
            info = api("repos/" + repo)
            age = dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(info["pushed_at"].replace("Z", "+00:00"))
            if info["archived"] or age.days > 180:
                failed.append("Archived or stale upstream: " + repo)
        except (OSError, KeyError, ValueError):
            degraded.add(repo)
    if len(public) == len(SHADOWROCKET_RULES_URLS):
        failed.extend(audit_sizes(public, SHADOWROCKET_RULES_URLS))
        failed.extend(audit_profiles(public, services))
        # Keep the upstream classification checks separate from first-match decisions.
        for name in ("direct_domain_set", "proxy_domain_set"):
            entries = public[resources[name]]
            for group, hosts in services.items():
                for host in hosts:
                    labels = host.split(".")
                    matched = host in entries or any("." + ".".join(labels[i:]) in entries for i in range(len(labels)))
                    if matched != ((group == "domestic") == (name == "direct_domain_set")):
                        failed.append(f"{name}: unexpected classification for {host}")
    else:
        print("Domain audit incomplete. Not all lists could be fetched.")
    previous = set()
    if degraded:
        try:
            previous = previous_warnings()
        except Exception:
            print("::warning::Previous weekly check unavailable. Review the summary.")
    for name in sorted(degraded):
        print(f"::warning title=Resource unavailable::{name}")
    repeated = sorted(degraded & previous)
    if repeated:
        failed.append("Unavailable in two weekly checks: " + ", ".join(repeated))
    summary = (f"{len(public)}/8 lists, {sum(map(len, services.values())) if len(public) == 8 else 0} domains, "
               f"4 GeoX targets, {len(repos)} upstreams. Degraded: {', '.join(sorted(degraded)) or 'none'}.")
    print(summary)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf8") as out:
            print(summary, file=out)
    if os.getenv("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf8") as out:
            print("degraded=" + str(bool(degraded)).lower(), file=out)
            print("health_summary=" + " | ".join(failed[:5]).replace("\n", " ").replace("\r", " "), file=out)
            print("persistent=" + str(bool(repeated)).lower(), file=out)
    for error in failed:
        print("::error::" + error)
    # Persistent availability alerts use one deduplicated issue instead of a failed run every week.
    return int(len(failed) > int(bool(repeated)))


if __name__ == "__main__":
    sys.exit(run())
