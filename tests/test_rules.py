#!/usr/bin/env python3
"""
Offline P0 anti-leak, syntax, and client-compatibility regression test suite for proxy-rules-hub.
Runs with Python stdlib unittest (zero extra dependencies, zero network calls).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build as builder  # noqa: E402


class CustomYamlParserTests(unittest.TestCase):
    def test_parse_sanitizes_wildcards_and_rejects_invalid_domains(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "custom.yaml"
            p.write_text(
                "direct_domains:\n  - +.Example.COM\n  - *.sub.example.com\n"
                "proxy_domains:\n  - .ms\nreject_domains: []\n",
                encoding="utf-8",
            )
            cfg = builder.parse_custom_yaml(str(p))
            self.assertEqual(cfg["direct_domains"], ["example.com", "sub.example.com"])
            self.assertEqual(cfg["proxy_domains"], ["ms"])
            self.assertEqual(cfg["reject_domains"], [])

            p_bad = Path(tmpdir) / "bad.yaml"
            p_bad.write_text("direct_domains:\n  - bad domain!.com\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                builder.parse_custom_yaml(str(p_bad))


class GeneratedDistRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cfg = builder.parse_custom_yaml(builder.CUSTOM_YAML)
        cls.dist = ROOT / "dist"

    def _read(self, rel: str) -> str:
        return (self.dist / rel).read_text(encoding="utf-8")

    def test_dist_matches_current_builder_output(self) -> None:
        expected = {
            "clash-verge/Script.js": builder.build_clash_verge_script(self.cfg),
            "mihomo/override.yaml": builder.build_mihomo_override_yaml(self.cfg),
            "v2rayn/routing.json": builder.build_v2rayn_routing(self.cfg),
            "v2rayn/dns-xray.json": builder.build_v2rayn_dns_xray(self.cfg),
            "v2rayn/dns-singbox.json": builder.build_v2rayn_dns_singbox(self.cfg),
            "sing-box/route.json": builder.build_singbox_full_dns_route(self.cfg),
            "shadowrocket/rules.conf": builder.build_shadowrocket_conf(self.cfg),
            "surge/rules-snippet.conf": builder.build_surge_snippet(self.cfg),
            "loon/rules-snippet.conf": builder.build_loon_snippet(self.cfg),
        }
        for rel, content in expected.items():
            self.assertEqual(
                self._read(rel),
                content,
                f"dist/{rel} is out of date; run `python scripts/build.py`",
            )

    def test_pure_ip_doh_and_official_jsdelivr_across_all_dist(self) -> None:
        for root_dir, _, files in os.walk(self.dist):
            for fn in files:
                path = Path(root_dir) / fn
                txt = path.read_text(encoding="utf-8")
                self.assertNotIn("doh.pub", txt, f"Hostname DoH doh.pub found in {path}")
                self.assertNotIn(
                    "testingcf.jsdelivr.net",
                    txt,
                    f"Unofficial testingcf alias found in {path}; use official cdn.jsdelivr.net",
                )

    def test_singbox_p0_gates(self) -> None:
        for rel in ("sing-box/route.json", "v2rayn/dns-singbox.json"):
            raw = self._read(rel)
            json.loads(raw)
            self.assertNotIn('"detour": "direct"', raw)
            self.assertNotIn('"independent_cache"', raw)
            self.assertNotIn('"download_detour"', raw)

        sb = json.loads(self._read("sing-box/route.json"))
        self.assertEqual(sb["dns"]["final"], "dns-remote")
        self.assertEqual(sb["dns"]["strategy"], "ipv4_only")
        self.assertEqual(sb["dns"]["rules"][0]["action"], "predefined")
        declared = {x["tag"] for x in sb["route"]["rule_set"]}
        for section in (sb["dns"]["rules"], sb["route"]["rules"]):
            for rule in section:
                rs = rule.get("rule_set")
                if isinstance(rs, str):
                    self.assertIn(rs, declared)
                elif isinstance(rs, list):
                    for tag in rs:
                        self.assertIn(tag, declared)

        # Verify overseas raw IPv6 reject sits strictly after resolve(ipv4_only) and geoip-cn
        route_rules = sb["route"]["rules"]
        idx_resolve = next(i for i, r in enumerate(route_rules) if r.get("action") == "resolve")
        idx_geoip_cn = next(i for i, r in enumerate(route_rules) if r.get("rule_set") == "geoip-cn")
        idx_v6_reject = next(i for i, r in enumerate(route_rules) if r.get("ip_cidr") == ["::/0"] and r.get("action") == "reject")
        self.assertLess(idx_resolve, idx_geoip_cn)
        self.assertLess(idx_geoip_cn, idx_v6_reject)

    def test_v2rayn_p0_gates(self) -> None:
        v2r = json.loads(self._read("v2rayn/routing.json"))
        for r in v2r:
            self.assertNotEqual(r.get("port"), "0-65535", "port 0-65535 breaks geoip:cn!")
            self.assertFalse("domain" in r and "ip" in r, "Mixed domain+ip AND trap!")
            self.assertNotIn("::/0", r.get("ip", []), "Do not put ::/0 in shared v2rayNG routing.json (breaks dual-stack Android without UseIPv4 DNS)")

        v2x = json.loads(self._read("v2rayn/dns-xray.json"))
        self.assertIs(v2x.get("disableFallbackIfMatch"), False)
        self.assertEqual(v2x.get("queryStrategy"), "UseIPv4")
        dict_servers = [s for s in v2x["servers"] if isinstance(s, dict)]
        str_servers = [s for s in v2x["servers"] if isinstance(s, str)]
        self.assertEqual(str_servers, ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"])
        for s in dict_servers:
            self.assertIs(s.get("skipFallback"), True)
        self.assertIs(dict_servers[0].get("finalQuery"), True)
        self.assertIs(dict_servers[2].get("finalQuery"), True)
        self.assertIs(dict_servers[3].get("finalQuery"), True)
        self.assertEqual(dict_servers[4].get("expectedIPs"), ["geoip:cn"])
        self.assertFalse(dict_servers[4].get("finalQuery"))

    def test_clash_verge_and_mihomo_p0_gates_and_cn2_safety(self) -> None:
        js = self._read("clash-verge/Script.js")
        yaml_txt = self._read("mihomo/override.yaml")

        for rel, txt in (("clash-verge/Script.js", js), ("mihomo/override.yaml", yaml_txt)):
            self.assertNotIn("geosite:private,+.", txt, f"Mixed geosite and +. wildcard in {rel}")
            geoip_idx = txt.find("GEOIP,CN,DIRECT")
            ipv6_reject_idx = txt.find("IP-CIDR6,::/0,REJECT,no-resolve")
            self.assertNotEqual(geoip_idx, -1, f"Missing GEOIP,CN,DIRECT in {rel}")
            self.assertNotEqual(ipv6_reject_idx, -1, f"Missing IP-CIDR6,::/0,REJECT,no-resolve in {rel}")
            self.assertGreater(
                ipv6_reject_idx,
                geoip_idx,
                f"IP-CIDR6,::/0,REJECT must come AFTER GEOIP,CN,DIRECT in {rel} so domestic CN IPv6 PCDN works",
            )

        self.assertIn("proxy-server-nameserver-policy", js)
        self.assertIn("exclude-filter", js)
        self.assertIn("policyKeyMatchesProxyServer", js)
        self.assertIn("(?-i:", js)

        # Verify AI region regexes keep CN2 routes & lowercase "by" while blocking HK/MO/RU/CN/BY/IR/KP
        m_strict = re.search(r'const AI_BLOCKED_STRICT_PATTERN =\s*\n\s*"([^"]+)";', js)
        m_en = re.search(r'const AI_BLOCKED_EN_PATTERN =\s*\n\s*"([^"]+)";', js)
        self.assertIsNotNone(m_strict)
        self.assertIsNotNone(m_en)
        strict_pat = m_strict.group(1).replace("\\\\", "\\")
        en_pat = m_en.group(1).replace("\\\\", "\\")
        # Ensure Go RE2 compatibility (no lookahead/lookbehind)
        self.assertNotIn("(?!", strict_pat)
        self.assertNotIn("(?=", strict_pat)
        self.assertNotIn("(?<", strict_pat)

        rx_strict = re.compile(strict_pat)
        rx_en = re.compile(en_pat, re.IGNORECASE)
        is_blocked = lambda name: bool(rx_strict.search(name) or rx_en.search(name))

        for should_allow in (
            "美国 CN2 GIA",
            "US-CN2-01",
            "日本 CN2",
            "新加坡 SG-01",
            "US-01 by Alice",
            "Tokyo Reality",
        ):
            self.assertFalse(is_blocked(should_allow), f"False-blocked AI-safe node: {should_allow}")

        for should_block in (
            "香港 01",
            "HK01",
            "HKG-Premium",
            "澳门 MO-01",
            "CN-01 回国",
            "CN01",
            "PEK-01",
            "俄罗斯 MOW-01",
            "Hong Kong 02",
            "BY-01",
        ):
            self.assertTrue(is_blocked(should_block), f"Failed to block restricted AI node: {should_block}")

        # If Node.js is available locally, syntax-check Script.js too
        if shutil.which("node"):
            res = subprocess.run(["node", "--check", str(self.dist / "clash-verge/Script.js")], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"node --check failed: {res.stderr}")

    def test_shadowrocket_surge_loon_p0_gates_and_ipv6_order(self) -> None:
        sr = self._read("shadowrocket/rules.conf")
        self.assertIn("hijack-dns = *:53", sr)
        self.assertIn("https://1.1.1.1/dns-query#proxy", sr)
        self.assertIn("ipv6 = true", sr)
        self.assertIn("bytevcloudapi.com", sr)
        self.assertIn("byteicdn.com", sr)

        sg = self._read("surge/rules-snippet.conf")
        self.assertIn("FINAL,PROXY,dns-failed", sg)
        self.assertIn("REJECT-NO-DROP", sg)

        ln = self._read("loon/rules-snippet.conf")
        self.assertIn("[Remote Rule]", ln)
        self.assertFalse(any(line.strip().startswith("DOMAIN-SET,") for line in ln.splitlines()))

        for rel, txt in (
            ("shadowrocket/rules.conf", sr),
            ("surge/rules-snippet.conf", sg),
            ("loon/rules-snippet.conf", ln),
        ):
            for i, line in enumerate(txt.splitlines(), 1):
                s = line.strip()
                if s.startswith(("IP-CIDR,", "IP-CIDR6,", "GEOIP,")):
                    self.assertTrue(s.endswith(",no-resolve"), f"Missing no-resolve at {rel}:{i}: {s}")
                self.assertNotIn("geoip/classical/private.list", s, f"Unprotected remote geoip list at {rel}:{i}")

            geoip_idx = txt.find("GEOIP,CN,DIRECT,no-resolve")
            ipv6_reject_idx = txt.find("IP-CIDR6,::/0,REJECT,no-resolve")
            self.assertNotEqual(geoip_idx, -1, f"Missing GEOIP,CN in {rel}")
            self.assertNotEqual(ipv6_reject_idx, -1, f"Missing IP-CIDR6,::/0,REJECT in {rel}")
            for req_v6 in ("IP-CIDR6,::1/128,DIRECT,no-resolve", "IP-CIDR6,fc00::/7,DIRECT,no-resolve", "IP-CIDR6,fe80::/10,DIRECT,no-resolve", "IP-CIDR6,ff00::/8,DIRECT,no-resolve"):
                pos = txt.find(req_v6)
                self.assertNotEqual(pos, -1, f"Missing {req_v6} in {rel}")
                self.assertLess(pos, ipv6_reject_idx, f"{req_v6} must precede ::/0 reject in {rel}")
            self.assertGreater(
                ipv6_reject_idx,
                geoip_idx,
                f"IP-CIDR6,::/0,REJECT must come AFTER GEOIP,CN,DIRECT,no-resolve in {rel}",
            )


if __name__ == "__main__":
    unittest.main()
