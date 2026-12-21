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
from unittest import mock
from urllib.error import HTTPError
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build as builder  # noqa: E402
import audit  # noqa: E402


class BinaryHealthTests(unittest.TestCase):
    url = "https://cdn.example.test/file.srs"

    @staticmethod
    def response(status, length=None, sample=b"SRS" + bytes(253)):
        response = mock.MagicMock(status=status, headers={"Content-Length": length})
        response.__enter__.return_value = response
        response.read.return_value = sample
        return response

    def denied(self):
        return HTTPError(self.url, 403, "Forbidden", {}, None)

    @mock.patch("audit.time.sleep")
    @mock.patch("audit.urllib.request.urlopen")
    def test_cdn_fallback_is_bounded(self, get, sleep):
        get.return_value = self.response(200, "1024")
        audit.check_binary(self.url)
        self.assertEqual(get.call_count, 1)
        self.assertEqual(get.call_args.args[0].get_method(), "HEAD")
        for head in (self.denied(), self.response(200), self.response(200, "12")):
            get.reset_mock()
            sample = self.response(206)
            get.side_effect = [head, sample]
            audit.check_binary(self.url)
            self.assertEqual(get.call_args.args[0].get_header("Range"), "bytes=0-255")
            sample.read.assert_called_once_with(256)
        get.side_effect = [self.denied(), self.denied(), self.response(200)]
        audit.check_binary(self.url)
        self.assertFalse(get.call_args.args[0].has_header("Range"))

    @mock.patch("audit.time.sleep")
    @mock.patch("audit.urllib.request.urlopen")
    def test_persistent_failures_and_invalid_assets_still_fail(self, get, sleep):
        for failure in (self.denied(), TimeoutError(), self.response(200, sample=b"SRS"),
                        self.response(200, sample=b"<html>" + bytes(200)), self.response(200, sample=bytes(256))):
            get.reset_mock()
            get.side_effect = [self.denied(), failure, failure, failure]
            with self.assertRaisesRegex(RuntimeError, "Binary check failed"):
                audit.check_binary(self.url)
            self.assertEqual(get.call_count, 4)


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

            p_conflict = Path(tmpdir) / "conflict.yaml"
            p_conflict.write_text(
                "direct_domains:\n  - example.com\nproxy_domains:\n  - example.com\nreject_domains: []\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                builder.parse_custom_yaml(str(p_conflict))

    def test_reject_domains_wired_to_dns_and_route_layers(self) -> None:
        cfg = {
            "direct_domains": ["captive.apple.com"],
            "proxy_domains": ["example.org"],
            "reject_domains": ["ads.example.net", "tracker.example.net"],
        }
        js = builder.build_clash_verge_script(cfg)
        for domain in cfg["reject_domains"]:
            self.assertEqual(builder.dns_policies(cfg)["+." + domain], ["rcode://success"])
        self.assertIn('"DOMAIN-SUFFIX,ads.example.net,REJECT",', js)

        ym = builder.build_mihomo_override_yaml(cfg)
        self.assertIn('"+.ads.example.net":\n      - "rcode://success"', ym)
        self.assertIn("- DOMAIN-SUFFIX,ads.example.net,REJECT", ym)

        sb_dns = json.loads(builder.build_v2rayn_dns_singbox(cfg))
        reject_dns_rules = [r for r in sb_dns["rules"] if r.get("action") == "reject"]
        self.assertEqual(len(reject_dns_rules), 1)
        self.assertEqual(reject_dns_rules[0]["domain_suffix"], ["ads.example.net", "tracker.example.net"])

        sb_full = json.loads(builder.build_singbox_full_dns_route(cfg))
        reject_route_rules = [r for r in sb_full["route"]["rules"] if r.get("domain_suffix") == ["ads.example.net", "tracker.example.net"]]
        self.assertEqual(len(reject_route_rules), 1)
        self.assertEqual(reject_route_rules[0]["action"], "reject")

        # Empty lists must still produce valid JSON/JS/YAML without dangling keys
        empty_cfg = {"direct_domains": [], "proxy_domains": [], "reject_domains": []}
        json.loads(builder.build_v2rayn_dns_singbox(empty_cfg))
        json.loads(builder.build_singbox_full_dns_route(empty_cfg))
        json.loads(builder.build_v2rayn_routing(empty_cfg))
        json.loads(builder.build_v2rayn_dns_xray(empty_cfg))
        builder.build_clash_verge_script(empty_cfg)
        builder.build_mihomo_override_yaml(empty_cfg)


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
        actual_files = {p.relative_to(self.dist).as_posix() for p in self.dist.rglob("*") if p.is_file()}
        self.assertEqual(actual_files, set(expected))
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
        sb_v2 = json.loads(self._read("v2rayn/dns-singbox.json"))
        self.assertEqual(sb["dns"]["final"], "dns-remote")
        self.assertEqual(sb["dns"]["strategy"], "ipv4_only")
        self.assertEqual(sb["dns"]["rules"][0]["action"], "predefined")
        # v2rayN strict Rule4Sbox schema: query_type MUST be List<int> ([65, 64]) and rule_set MUST be List<string>
        self.assertEqual(sb_v2["rules"][0]["query_type"], [65, 64])
        self.assertTrue(all(isinstance(qt, int) for qt in sb_v2["rules"][0]["query_type"]))
        for rule in sb_v2["rules"]:
            if "rule_set" in rule:
                self.assertIsInstance(rule["rule_set"], list, f"v2rayN requires rule_set to be a list: {rule}")

        declared = {x["tag"] for x in sb["route"]["rule_set"]}
        for section in (sb["dns"]["rules"], sb["route"]["rules"]):
            for rule in section:
                rs = rule.get("rule_set")
                if rs is not None:
                    self.assertIsInstance(rs, list, f"Normalize rule_set to list for consistency: {rule}")
                    for tag in rs:
                        self.assertIn(tag, declared)

        route_rules = sb["route"]["rules"]
        self.assertNotIn("resolve", [r.get("action") for r in route_rules])
        self.assertIn({"port": 853, "action": "reject"}, route_rules)
        idx_geoip_cn = next(i for i, r in enumerate(route_rules) if r.get("rule_set") == ["geoip-cn"])
        idx_v6_reject = next(i for i, r in enumerate(route_rules) if r.get("ip_cidr") == ["::/0"] and r.get("action") == "reject")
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
        self.assertEqual(v2r[0]["port"], "853")
        self.assertEqual(v2r[0]["outboundTag"], "block")
        def servers_for(domain):
            return [s for s in dict_servers if domain in s["domains"]]
        layers = ["domain:github.com", "geosite:private", "domain:byteicdn.com",
                  "geosite:category-ai-!cn", "geosite:apple@cn", "geosite:geolocation-!cn", "geosite:cn"]
        previous = -1
        for key in layers:
            pair = servers_for(key)
            self.assertGreater(dict_servers.index(pair[0]), previous)
            previous = dict_servers.index(pair[-1])
            if key == "geosite:private":
                self.assertEqual(pair[0]["address"], "localhost")
                self.assertTrue(pair[0]["finalQuery"])
                continue
            local = key in ("domain:byteicdn.com", "geosite:apple@cn", "geosite:cn")
            expected = ([u.replace("https:", "https+local:") for u in builder.BOOTSTRAP]
                        if local else str_servers)
            self.assertEqual([v["address"] for v in pair], expected)
            self.assertFalse(pair[0].get("finalQuery"))
            if key == "geosite:cn":
                for server in pair:
                    self.assertEqual(server["expectedIPs"], ["geoip:cn"])
            else:
                self.assertTrue(pair[1]["finalQuery"])

    def test_upstream_safety_and_first_match(self):
        sources = builder.APPLE_RULES_URLS
        data = {sources[k]: range(v) for k, v in audit.BASELINES.items()}
        self.assertEqual(audit.audit_sizes(data, sources), [])
        data[sources["direct_domain_set"]] = range(200)
        data[sources["proxy_domain_set"]] = range(90000)
        self.assertEqual(len(audit.audit_sizes(data, sources)), 2)
        tables = {"https://example.test/domains": audit.Domains([".example.com", "exact.test"])}
        decide = audit.decisions("DOMAIN-SUFFIX,login.example.com,PROXY\nFINAL,PROXY\n"
                                 "[Remote Rule]\nhttps://example.test/domains, policy=DIRECT, enabled=true", tables)
        self.assertEqual(decide("login.example.com"), "PROXY")
        self.assertEqual(decide("api.example.com"), "DIRECT")
        self.assertEqual(decide("example.com"), "DIRECT")
        self.assertEqual(decide("sub.exact.test"), "PROXY")
        self.assertEqual(decide("exact.test"), "DIRECT")
        self.assertEqual(decide("notexample.com"), "PROXY")

    def test_shared_overseas_pins(self):
        xray = json.loads(self._read("v2rayn/routing.json"))
        sb = json.loads(self._read("sing-box/route.json"))
        for domain in builder.AI_SUFFIXES:
            self.assertTrue(any("domain:" + domain in r.get("domain", []) and r["outboundTag"] == "proxy"
                                for r in xray))
            self.assertTrue(any(domain in r.get("domain_suffix", []) and r.get("outbound") == "proxy"
                                for r in sb["route"]["rules"]))
            for path in ["shadowrocket/rules.conf", "surge/rules-snippet.conf", "loon/rules-snippet.conf"]:
                txt = self._read(path)
                self.assertLess(txt.index("DOMAIN-SUFFIX," + domain + ",PROXY"), txt.index("GEOIP,CN,"))

    def test_clash_verge_and_mihomo_p0_gates(self) -> None:
        js = self._read("clash-verge/Script.js")
        yaml_txt = self._read("mihomo/override.yaml")

        for rel, txt in (("clash-verge/Script.js", js), ("mihomo/override.yaml", yaml_txt)):
            self.assertNotIn("geosite:private,+.", txt, f"Mixed geosite and +. wildcard in {rel}")
            geoip_idx = txt.find("GEOIP,CN,DIRECT,no-resolve")
            ipv6_reject_idx = txt.find("IP-CIDR6,::/0,REJECT,no-resolve")
            self.assertNotEqual(geoip_idx, -1, f"Missing GEOIP,CN,DIRECT in {rel}")
            self.assertNotEqual(ipv6_reject_idx, -1, f"Missing IP-CIDR6,::/0,REJECT,no-resolve in {rel}")
            self.assertGreater(
                ipv6_reject_idx,
                geoip_idx,
                f"IP-CIDR6,::/0,REJECT must come AFTER GEOIP,CN,DIRECT in {rel} so domestic CN IPv6 PCDN works",
            )

        self.assertNotIn("proxy-server-nameserver-policy", js)
        self.assertIn("exclude-filter", js)
        self.assertNotIn("ensureDirectTag", js)
        self.assertNotIn("AI 专用", js)
        self.assertIn('healthGroup("故障转移", "fallback", 120)', js)
        self.assertIn('"direct-nameserver-follow-policy": true', js)
        self.assertIn("direct-nameserver-follow-policy: true", yaml_txt)
        # macOS TUN compatibility: must NOT hardcode non-utun device name or mtu: 1500
        self.assertNotIn('device: "Mihomo"', js)
        self.assertNotIn("mtu: 1500", js)

        # Verify INFO_NODE_PATTERN filters info lines without false-blocking real nodes containing "流量"
        m_info = re.search(r'const INFO_NODE_PATTERN =\s*\n\s*"([^"]+)";', js)
        self.assertIsNotNone(m_info)
        info_pat = m_info.group(1).replace("\\\\", "\\")
        rx_info = re.compile(info_pat, re.IGNORECASE)
        for real_node in ("美国-大流量-01", "日本-0.5x流量", "新加坡-不限流量"):
            self.assertFalse(rx_info.search(real_node), f"INFO_NODE_PATTERN false-blocked real node: {real_node}")
        for fake_node in ("剩余流量：100GB", "流量重置：10天", "套餐到期：2027-01-01", "Traffic Reset: 5d"):
            self.assertTrue(rx_info.search(fake_node), f"INFO_NODE_PATTERN missed info node: {fake_node}")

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
        self.assertIn("encrypted-dns-server = https://223.5.5.5/dns-query", sg)
        self.assertIsNone(re.search(r"(?<!encrypted-)dns-server\s*=\s*https://", sg))

        ln = self._read("loon/rules-snippet.conf")
        self.assertIn("[Remote Rule]", ln)
        self.assertIn("block-quic=true", ln)
        for text in (ln, sg):
            self.assertIn("[Rule]\nDEST-PORT,853,REJECT\nDEST-PORT,53,REJECT", text)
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

    def test_ci_workflow_repo_liveness_regex_mirror_agnostic(self) -> None:
        wf = (ROOT / ".github" / "workflows" / "build.yml").read_text(encoding="utf-8")
        self.assertNotIn(r'cdn\.jsdelivr\.net/gh/', wf, "CI repo regex must not hardcode cdn.jsdelivr.net")
        self.assertIn(r"/gh/([^/]+/[^/@]+)@", wf)
        self.assertIn("dist/clash-verge/Script.js", wf)
        # Validate override.yaml locally if PyYAML or ruby is installed
        override_path = self.dist / "mihomo" / "override.yaml"
        try:
            import yaml  # type: ignore
            parsed = yaml.safe_load(override_path.read_text(encoding="utf-8"))
            self.assertIsInstance(parsed, dict)
            self.assertIn("rules", parsed)
        except ImportError:
            if shutil.which("ruby"):
                res = subprocess.run(
                    ["ruby", "-ryaml", "-e", "YAML.load_file(ARGV[0])", str(override_path)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, f"ruby YAML validation failed: {res.stderr}")


if __name__ == "__main__":
    unittest.main()
