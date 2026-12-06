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
                self.assertNotIn(
                    "blackmatrix7/ios_rule_script",
                    txt,
                    f"Archived upstream blackmatrix7/ios_rule_script found in {path}",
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
        # [0]=localhost(private+captive), [1..2]=overseas 1.1.1.1+8.8.8.8(final), [3..4]=@cn 223.5.5.5+1.12.12.12(final), [5..6]=cn 223.5.5.5+1.12.12.12(expectedIPs)
        self.assertEqual(len(dict_servers), 7)
        self.assertIs(dict_servers[0].get("finalQuery"), True)
        self.assertFalse(dict_servers[1].get("finalQuery"))
        self.assertIs(dict_servers[2].get("finalQuery"), True)
        self.assertEqual(dict_servers[3].get("address"), "https+local://223.5.5.5/dns-query")
        self.assertFalse(dict_servers[3].get("finalQuery"))
        self.assertEqual(dict_servers[4].get("address"), "https+local://1.12.12.12/dns-query")
        self.assertIs(dict_servers[4].get("finalQuery"), True)
        for idx in (5, 6):
            self.assertEqual(dict_servers[idx].get("expectedIPs"), ["geoip:cn"])
            self.assertFalse(dict_servers[idx].get("finalQuery"))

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
        self.assertIn('"direct-nameserver-follow-policy": true', js)
        self.assertIn("direct-nameserver-follow-policy: true", yaml_txt)
        # macOS TUN compatibility: must NOT hardcode non-utun device name or mtu: 1500
        self.assertNotIn('device: "Mihomo"', js)
        self.assertNotIn("mtu: 1500", js)

        # Verify AI region regexes keep CN2 routes, Canada (CAN), & lowercase "by" while blocking HK/MO/RU/CN/BY/IR/KP (including lowercase hk-01/cn-01)
        m_strict = re.search(r'const AI_BLOCKED_STRICT_PATTERN =\s*\n\s*"([^"]+)";', js)
        m_en = re.search(r'const AI_BLOCKED_EN_PATTERN =\s*\n\s*"([^"]+)";', js)
        self.assertIsNotNone(m_strict)
        self.assertIsNotNone(m_en)
        strict_pat = m_strict.group(1).replace("\\\\", "\\")
        en_pat = m_en.group(1).replace("\\\\", "\\")
        # Ensure Go RE2 compatibility (no lookahead/lookbehind)
        for pat in (strict_pat, en_pat):
            self.assertNotIn("(?!", pat)
            self.assertNotIn("(?=", pat)
            self.assertNotIn("(?<", pat)

        rx_strict = re.compile(strict_pat)
        rx_en = re.compile(en_pat, re.IGNORECASE)
        is_blocked = lambda name: bool(rx_strict.search(name) or rx_en.search(name))

        for should_allow in (
            "美国 CN2 GIA",
            "US-CN2-01",
            "日本 CN2",
            "us-cn2-01",
            "新加坡 SG-01",
            "CAN-01 Toronto",
            "US-01 by Alice",
            "US-01 led light",
            "Tokyo Reality",
        ):
            self.assertFalse(is_blocked(should_allow), f"False-blocked AI-safe node: {should_allow}")

        for should_block in (
            "香港 01",
            "HK01",
            "hk-01",
            "hkg-02",
            "HKG-Premium",
            "澳门 MO-01",
            "CN-01 回国",
            "cn-01",
            "CN01",
            "PEK-01",
            "pek-02",
            "广州 01",
            "俄罗斯 MOW-01",
            "Hong Kong 02",
            "BY-01",
        ):
            self.assertTrue(is_blocked(should_block), f"Failed to block restricted AI node: {should_block}")

        # If Node.js is available locally, syntax-check AND functionally test Script.js runtime behavior
        if shutil.which("node"):
            script_path = str(self.dist / "clash-verge/Script.js")
            res = subprocess.run(["node", "--check", script_path], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"node --check failed: {res.stderr}")

            harness = r"""
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const code = fs.readFileSync(process.argv[1], 'utf8');
const ctx = {};
vm.createContext(ctx);
vm.runInContext(code, ctx);

// 1. ensureDirectTag must NOT corrupt system / dhcp:// / bare IPv6
assert.strictEqual(ctx.ensureDirectTag('system'), 'system');
assert.strictEqual(ctx.ensureDirectTag('system://'), 'system://');
assert.strictEqual(ctx.ensureDirectTag('dhcp://system'), 'dhcp://system');
assert.strictEqual(ctx.ensureDirectTag('dhcp://en0'), 'dhcp://en0');
assert.strictEqual(ctx.ensureDirectTag('2400:3200::1'), 'udp://[2400:3200::1]#DIRECT');
assert.strictEqual(ctx.ensureDirectTag('223.5.5.5'), '223.5.5.5#DIRECT');
assert.strictEqual(ctx.ensureDirectTag('https://223.5.5.5/dns-query#DIRECT'), 'https://223.5.5.5/dns-query#DIRECT');

// 2. Standard multi-node config with system/dhcp proxy-server-nameserver & no tun block
const out1 = ctx.main({
  proxies: [
    { name: 'hk-01', server: 'node1.example.net' },
    { name: 'US-01 CN2', server: 'node2.example.net' },
    { name: 'CAN-01 Toronto', server: 'node3.example.net' },
  ],
  dns: {
    'proxy-server-nameserver': ['system', 'dhcp://system', '2400:3200::1'],
  },
});
assert.strictEqual(out1.dns['direct-nameserver-follow-policy'], true);
assert.ok(out1.dns['proxy-server-nameserver'].includes('system'));
assert.ok(out1.dns['proxy-server-nameserver'].includes('dhcp://system'));
assert.ok(out1.dns['proxy-server-nameserver'].includes('udp://[2400:3200::1]#DIRECT'));
assert.strictEqual(out1.tun.enable, undefined);
assert.strictEqual(out1.tun.device, undefined);
const ai1 = out1['proxy-groups'].find((g) => g.name === 'AI 专用');
assert.ok(ai1, 'AI 专用 group should exist');
assert.ok(!ai1.proxies.includes('hk-01'), 'lowercase hk-01 must be excluded');
assert.ok(ai1.proxies.includes('US-01 CN2'));
assert.ok(ai1.proxies.includes('CAN-01 Toronto'));

// 3. Pure proxy-providers subscription: AI group must not default to PROXY; provider policy & hosts kept
const out2 = ctx.main({
  'proxy-providers': { sub1: { url: 'https://sub.provider.test/list' } },
  tun: { enable: true, device: 'utun9' },
  hosts: { 'sub.provider.test': '1.2.3.4', 'dirty.example.com': '9.9.9.9' },
  dns: {
    'proxy-server-nameserver-policy': { '+.internal.airport': ['119.29.29.29', 'system'] },
  },
});
assert.strictEqual(out2.tun.enable, true);
assert.strictEqual(out2.tun.device, 'utun9');
assert.deepStrictEqual(JSON.parse(JSON.stringify(out2.hosts)), { 'sub.provider.test': '1.2.3.4' });
assert.deepStrictEqual(JSON.parse(JSON.stringify(out2.dns['proxy-server-nameserver-policy']['+.internal.airport'])), ['119.29.29.29#DIRECT', 'system']);
const ai2 = out2['proxy-groups'].find((g) => g.name === 'AI 专用');
assert.strictEqual(ai2.proxies, undefined, 'pure provider AI group must not prepend PROXY ahead of use');
assert.deepStrictEqual(JSON.parse(JSON.stringify(ai2.use)), ['sub1']);
"""
            res_run = subprocess.run(["node", "-e", harness, script_path], capture_output=True, text=True)
            self.assertEqual(res_run.returncode, 0, f"Script.js runtime tests failed:\n{res_run.stderr}")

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
