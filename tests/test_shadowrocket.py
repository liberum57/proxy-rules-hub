"""Route service samples through the generated Shadowrocket rules and the real upstream lists."""
import os
from pathlib import Path
import unittest

from test_mihomo import service_cases
from test_privacy import ROOT
import build

DATA = Path(os.environ.get("SHADOWROCKET_DATA") or ROOT / "missing")
HAS_LISTS = all((DATA / name).is_file() for name in build.SHADOWROCKET_RULES_URLS)
if os.environ.get("REQUIRE_SHADOWROCKET_TESTS") == "1" and not HAS_LISTS:
    raise RuntimeError("Shadowrocket routing tests require every list referenced by rules.conf")


class DomainList:
    """Domain entries only. Regex, URL and IP entries are ignored, so no sample may depend on them."""

    def __init__(self, text, domain_set=False):
        self.exact, self.suffixes, self.keywords = set(), set(), []
        for line in map(str.strip, text.splitlines()):
            if not line or line.startswith("#"):
                continue
            if domain_set:
                (self.suffixes if line.startswith(".") else self.exact).add(line.lstrip("."))
                continue
            kind, value = line.split(",")[:2]
            if kind == "DOMAIN":
                self.exact.add(value)
            elif kind == "DOMAIN-SUFFIX":
                self.suffixes.add(value)
            elif kind == "DOMAIN-KEYWORD":
                self.keywords.append(value)

    def matches(self, host):
        return (host in self.exact or build.covering_suffix(host, self.suffixes) is not None
                or any(word in host for word in self.keywords))


def load_rules(conf, read_list):
    names = {url: name for name, url in build.SHADOWROCKET_RULES_URLS.items()}
    rules = []
    for line in conf.split("[Rule]\n", 1)[1].split("[Host]", 1)[0].splitlines():
        if not line or line.startswith("#"):
            continue
        kind, value, *rest = line.split(",")
        if kind == "FINAL":
            rules.append((None, value))
        elif kind in ("RULE-SET", "DOMAIN-SET"):
            rules.append((DomainList(read_list(names[value]), kind == "DOMAIN-SET"), rest[0]))
        elif kind in ("DOMAIN", "DOMAIN-SUFFIX"):
            rules.append((DomainList(line), rest[0]))
        elif kind not in ("DST-PORT", "IP-CIDR", "IP-CIDR6", "GEOIP"):
            raise ValueError("Unsupported rule: " + line)
    return rules


def route(rules, host):
    """First match wins for a TCP connection to host:443. IP rules use no-resolve."""
    return next(policy for matcher, policy in rules if matcher is None or matcher.matches(host))


class ShadowrocketRoutingTests(unittest.TestCase):
    def test_matcher_follows_list_syntax_and_order(self):
        urls = build.SHADOWROCKET_RULES_URLS
        conf = "\n".join(["[Rule]", "DST-PORT,53,REJECT", "DOMAIN,only.test,REJECT",
                          f"RULE-SET,{urls['ai']},PROXY", f"DOMAIN-SET,{urls['direct_domain_set']},DIRECT",
                          "GEOIP,CN,DIRECT,no-resolve", "FINAL,PROXY", "[Host]"])
        lists = {"ai": "# note\nDOMAIN-SUFFIX,ai.cn.test\nDOMAIN-KEYWORD,gpt\nURL-REGEX,^http://x",
                 "direct_domain_set": ".cn.test\nexact.test"}
        rules = load_rules(conf, lists.__getitem__)
        for host, policy in [("only.test", "REJECT"), ("a.only.test", "PROXY"), ("x.ai.cn.test", "PROXY"),
                             ("mygpt.cn.test", "PROXY"), ("cn.test", "DIRECT"), ("www.cn.test", "DIRECT"),
                             ("notcn.test", "PROXY"), ("exact.test", "DIRECT"), ("a.exact.test", "PROXY")]:
            with self.subTest(host=host):
                self.assertEqual(route(rules, host), policy)

    @unittest.skipUnless(HAS_LISTS, "Set SHADOWROCKET_DATA to the downloaded rule lists")
    def test_service_routes_match_policy(self):
        conf = (ROOT / "dist/shadowrocket/rules.conf").read_text("utf8")
        rules = load_rules(conf, lambda name: (DATA / name).read_text("utf8"))
        marker = build.extract_version_info(conf)["active_marker"].split(",")[1]
        cases = [(host, "DIRECT" if domestic else "PROXY") for host, domestic in service_cases()]
        cases += [(marker, "REJECT"), ("printer.lan", "DIRECT"), ("unlisted-host.route-audit-sample.com", "PROXY")]
        for host, policy in cases:
            with self.subTest(host=host):
                self.assertEqual(route(rules, host), policy)


if __name__ == "__main__":
    unittest.main()
