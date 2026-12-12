"""Check public list sizes and replay domain-only decisions in generated Apple profiles."""
from pathlib import Path

# Reference snapshot, 2026-12-12. Review large changes before updating these values.
BASELINES = {
    "private": 132, "steam_cn": 19, "microsoft_cn": 189, "apple_cn": 302,
    "ai": 61, "gfw": 4489, "proxy_domain_set": 27305, "proxy_ruleset": 27304,
    "direct_domain_set": 108681, "direct_ruleset": 108681,
}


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
        return (host in self.exact or
                any(".".join(labels[i:]) in self.suffix for i in range(len(labels))) or
                any(k in host for k in self.keywords))


def decisions(profile, lists):
    rules = []
    final = None
    for line in profile.splitlines():
        fields = [f.strip() for f in line.split(",")]
        kind = fields[0]
        if kind in ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"):
            rules.append((Domains([",".join(fields[:2])]), fields[2]))
        elif kind in ("RULE-SET", "DOMAIN-SET"):
            rules.append((lists[fields[1]], fields[2]))
        elif kind.startswith("https://") and "enabled=true" in fields:
            policy = next(f[7:] for f in fields if f.startswith("policy="))
            rules.append((lists[kind], policy))
        elif kind == "FINAL":
            final = fields[1]
    if final != "PROXY":
        raise ValueError("Expected FINAL,PROXY")
    # Loon evaluates remote domain rules before FINAL even though the section follows it.
    return lambda host: next((action for domains, action in rules if domains.matches(host)), final)


def audit_profiles(public_lists, services, dist=Path("dist")):
    tables = {url: Domains(lines) for url, lines in public_lists.items()}
    failures = []
    for rel in ("shadowrocket/rules.conf", "surge/rules-snippet.conf", "loon/rules-snippet.conf"):
        decide = decisions((dist / rel).read_text("utf8"), tables)
        for category, hosts in services.items():
            expected = "DIRECT" if category == "domestic" else "PROXY"
            for host in hosts:
                actual = decide(host)
                if actual != expected:
                    failures.append(f"{rel}: {host} expected {expected}, got {actual}")
    return failures
