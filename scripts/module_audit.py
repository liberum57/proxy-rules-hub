"""Audit the three opt-in Shadowrocket modules. Upstreams are data, never executable input."""
import concurrent.futures
import hashlib
import json
import os
import re
import sys
from pathlib import Path

import audit
import health
from build import REPO_SLUG, jsd

ROOT = Path(__file__).resolve().parents[1]
BASE = "shadowrocket-startup-ads.module"
SDK = "shadowrocket-ad-sdks.module"
EXTRA = "shadowrocket-startup-enhanced.module"
PUBLIC = f"https://raw.githubusercontent.com/{REPO_SLUG}/main/modules/"
HOSTS = ("app.bilibili.com", "edith.xiaohongshu.com", "edith.rnote.com",
         "bootrealtime.uve.weibo.com", "bootpreload.uve.weibo.com")
# Pin reviewed active directives, independent of descriptions and comments.
APPROVED = {
    BASE: "312885d8565a2772279e850880153dc5d167ed8e432408c063358e29c86b1473",
    SDK: "9f9ab85f10ad9ceed52b12f59d3284fb41b943e2f3667313ad7a9eb7fcf7baa8",
    EXTRA: "ead8e6ae28ba95f6c4e1c4d4ccee2e04809c0bdf83b86421272f438813cde3a2",
}
# These are review baselines, not download locations for the phone.
REFERENCES = {
    "awavenue": (jsd("TG-Twilight/AWAvenue-Ads-Rule@main/AWAvenue-Ads-Rule.txt"),
                 "a49cc55c3f4e446b0cbb486914c231317261b93be3d8f1b38bb45d3a85f3ee5c"),
    "anti-ad": (jsd("privacy-protection-tools/anti-AD@master/anti-ad-domains.txt"),
                "335645fa3706989ba47e161b23f652e8fc2e450fbdace86e17c97bbbc2ead298"),
    "fmz200": (jsd("fmz200/wool_scripts@main/Shadowrocket/module/blockAds.srmodule"),
               "b6f9d7b16a1323a8ea42cb770d822e2fcebf9e368f63fa39a691021434e15b31"),
    "osuphi": (jsd("osuphi/shadowrocket-startup-ads@main/StartupAds.module"),
               "f2eec84d870ec2b2b18d58a99383f0591eea9b1f4b8fe9f4a39b5418a4e4916f"),
}
SPLASH_REFERENCE = "97bd2aa5d93961ccf4a461c95a94d161806fe2db40814f5a70debab90bc4db84"


def digest(text):
    return hashlib.sha256(text.encode("utf8")).hexdigest()


def directives(name, text):
    active, meta = [], {}
    for line in text.splitlines():
        if not line or line.startswith("# "):
            continue
        if line.startswith("#!"):
            key, sep, value = line[2:].partition("=")
            if key in meta or not sep or not value or active:
                raise ValueError(f"{name}: invalid metadata")
            meta[key] = value
        else:
            active.append(line)
    if (set(meta) != {"name", "desc", "homepage", "raw-url", "system", "date"}
            or meta["raw-url"] != PUBLIC + name or meta["system"] != "ios"
            or meta["homepage"] != f"https://github.com/{REPO_SLUG}"):
        raise ValueError(f"{name}: unexpected metadata or update URL")
    if name == EXTRA:
        if [x for x in active if x.startswith("[")] != ["[Rule]", "[Body Rewrite]", "[Map Local]", "[MITM]"]:
            raise ValueError("Unexpected enhanced module sections")
        if active[-1] != "hostname = %APPEND% " + ", ".join(HOSTS):
            raise ValueError("Unexpected HTTPS decryption scope")
        if active[1:active.index("[Body Rewrite]")] != [
                f"AND,((PROTOCOL,QUIC),(DOMAIN,{h})),REJECT" for h in HOSTS[:3]]:
            raise ValueError("Unexpected QUIC scope")
    else:
        kind, count = ("DOMAIN", 26) if name == BASE else ("DOMAIN-SUFFIX", 15)
        if (len(active) != count + 1 or active[0] != "[Rule]" or len(set(active)) != len(active)
                or not all(re.fullmatch(kind + r",[a-z0-9.-]+,REJECT", x) for x in active[1:])):
            raise ValueError(f"{name}: expected only {count} distinct {kind} rejections")
    actual = digest("\n".join(active))
    if actual != APPROVED[name]:
        raise ValueError(f"{name}: unreviewed directives (SHA-256 {actual})")
    return active


def check_local(folder=ROOT / "modules"):
    if {p.name for p in folder.glob("*.module")} != set(APPROVED):
        raise ValueError("Expected exactly three published modules")
    rules = {name: directives(name, (folder / name).read_text("utf8")) for name in APPROVED}
    base, sdk = ({x.split(",")[1] for x in rules[n][1:]} for n in (BASE, SDK))
    services = json.loads((ROOT / "tests/service_domains.json").read_text("utf8"))
    protected = set(HOSTS) | {"dns.jd.com", "amdc.m.youku.com", "httpdns.n.netease.com",
                              "httpdns.music.163.com", "interface.music.163.com", "l.ykimg.com"}
    protected.update(h for group in services.values() for h in group)
    sr = (ROOT / "dist/shadowrocket/rules.conf").read_text("utf8")
    protected.update(x.split(",")[1] for x in sr.splitlines() if x.startswith(("DOMAIN,", "DOMAIN-SUFFIX,")))
    for host in protected | base:
        if (host in protected and host in base) or any(host == s or host.endswith("." + s) for s in sdk):
            raise ValueError(f"Module overlap or protected host rejected: {host}")
    print(f"Verified 26 base hosts, 15 SDK suffixes, 5 optional MITM hosts, {len(protected)} controls.")
    return base, sdk


def reference_changes(bodies, base, sdk):
    """Return actionable deltas only. Never compile an upstream regex or evaluate upstream jq."""
    changes = []
    lists = {}
    for name, body in bodies.items():
        if name == "osuphi":
            if "[Body Rewrite]" not in body or "[Map Local]" not in body or "[MITM]" not in body:
                raise ValueError("osuphi: invalid module reference")
            selected = [line for line in body.splitlines() if line.startswith(("http-response-jq ", "^"))
                        and any(marker in line for marker in
                                (r"app\.bilibili\.com/", r"edith\.", r"bootpreload\.", r"bootrealtime\."))]
            if digest("\n".join(sorted(selected))) != SPLASH_REFERENCE:
                changes.append("osuphi: review splash paths or response changes for Bilibili, XHS and Weibo")
            continue
        if name == "awavenue":
            entries = {s[2:-1] for s in body.splitlines() if s.startswith("||") and s.endswith("^")}
        elif name == "anti-ad":
            entries = {s for s in body.splitlines() if s and not s.startswith("#") and "." in s}
        else:
            entries = {s.split(",")[1] for s in body.splitlines() if s.startswith(("DOMAIN,", "DOMAIN-SUFFIX,"))}
        if len(entries) < 100:
            raise ValueError(f"{name}: truncated or unrecognized reference list")
        lists[name] = entries
    for name, expected in (("anti-ad", base | sdk), ("awavenue", sdk)):
        if name in lists and (missing := expected - lists[name]):
            changes.append(name + " no longer lists: " + ", ".join(sorted(missing)))
    if "awavenue" in lists and "fmz200" in lists:
        missing = base - lists["awavenue"] - lists["fmz200"]
        if missing:
            changes.append("No longer in fmz200 or AWAvenue: " + ", ".join(sorted(missing)))
    return changes


def online():
    base, sdk = check_local()
    urls = {k: v[0] for k, v in REFERENCES.items()}
    # A fresh push may still be propagating through raw.github. Check main on the daily run.
    if os.getenv("GITHUB_EVENT_NAME") in ("schedule", "workflow_dispatch"):
        urls.update({name: PUBLIC + name for name in APPROVED})
    bodies, notes, failures, degraded, thresholds, summary = {}, [], [], set(), {}, []
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        jobs = {pool.submit(audit.fetch_text, url): name for name, url in urls.items()}
        for job in concurrent.futures.as_completed(jobs):
            name = jobs[job]
            try:
                text, fallback = job.result()
                if fallback:
                    notes.append(f"{name}: verified using a fallback mirror")
                if name in APPROVED:
                    if text != (ROOT / "modules" / name).read_text("utf8"):
                        failures.append(f"{name}: published content differs from checkout")
                    else:
                        summary.append(f"{name}: public download matches")
                else:
                    bodies[name] = text
                    sha = digest(text)
                    state = "unchanged" if sha == REFERENCES[name][1] else "changed since review"
                    summary.append(f"{name}: {state} ({sha})")
            except TimeoutError:
                degraded.add("offline-" + name)
            except Exception as exc:
                if audit.mirror_missing(exc.__cause__ or exc):
                    key = "missing-" + name
                    thresholds[key] = 1
                    degraded.add(key)
                else:
                    failures.append(f"{name}: invalid download ({type(exc).__name__})")
    if os.getenv("GITHUB_EVENT_NAME") != "schedule":
        thresholds.update({key: 1 for key in degraded})
    changes = reference_changes(bodies, base, sdk)
    if changes:
        notes.extend(changes)
        summary.append("Review relevant upstream changes. No automatic imports.")
    summary.insert(0, f"Shadowrocket modules: 3 checked locally, {len(bodies)}/4 references available.")
    return health.report("\n\n".join(summary), failures, degraded, job_name="module-health",
                         notes=notes, thresholds=thresholds)


if __name__ == "__main__":
    if sys.argv[1:] == ["--online"]:
        sys.exit(online())
    check_local()
