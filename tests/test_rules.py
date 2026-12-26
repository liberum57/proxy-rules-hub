#!/usr/bin/env python3
"""
Offline P0 anti-leak, version-marker, syntax, and client-compatibility regression tests for proxy-rules-hub.
Runs with Python stdlib unittest (zero extra dependencies, zero network calls).
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build as builder  # noqa: E402


class CustomYamlParserTests(unittest.TestCase):
    def test_requires_all_categories_and_explicit_empty_lists(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "custom.yaml"
            keys = ("direct_domains", "proxy_domains", "reject_domains")
            rows = [key + ": []" for key in keys]
            path.write_text("\n".join(rows), "utf8")
            self.assertEqual(builder.parse_custom_yaml(path), {key: [] for key in keys})
            for content in ["", "# no rules", *("\n".join(r for r in rows if r != row) for row in rows),
                            "direct_domains: []\nproxy_domains: # missing items\nreject_domains: []"]:
                with self.subTest(content=content), self.assertRaises(ValueError):
                    path.write_text(content, "utf8")
                    builder.parse_custom_yaml(path)

    def test_ambiguous_or_invalid_rules_fail_before_generation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "custom.yaml"
            for bad in ["proxy_domains: []\n  - a.test", "direct_domains:\ndirect_domains:",
                        "reject_domains:\n  - *. ", "proxy_domains:\n  - 'a.test",
                        "direct_domains:\n  -example.com", "direct_domains:\n  - " + "x" * 64 + ".test",
                        "proxy_domains:\n  - " + ".".join(["a" * 63] * 4)]:
                with self.subTest(bad=bad):
                    path.write_text(bad, encoding="utf8")
                    with self.assertRaises(ValueError):
                        builder.parse_custom_yaml(path)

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

    def test_overlapping_domains_fail_before_generation(self) -> None:
        def parse(**lists):
            path.write_text("\n".join(
                f"{key}_domains:" + ("".join(f"\n  - {d}" for d in lists[key]) if key in lists else " []")
                for key in ("direct", "proxy", "reject")), "utf8")
            return builder.parse_custom_yaml(path)

        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "custom.yaml"
            for bad, message in [
                (dict(direct=["cdn.a.test"], proxy=["a.test"]), "never applies"),
                (dict(direct=["cdn.a.test"], reject=["a.test"]), "never applies"),
                (dict(proxy=["cdn.a.test"], reject=["a.test"]), "never applies"),
                (dict(direct=["a.test"], reject=["a.test"]), "never applies"),
                (dict(direct=["api.openai.com"]), "protected AI domain"),
                (dict(direct=["claude.ai"]), "protected AI domain"),
                (dict(direct=["googleapis.com"]), "protected AI domain"),
            ]:
                with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, message):
                    parse(**bad)
            # A narrower exception with higher priority is valid, and only whole labels overlap.
            for good in (dict(direct=["a.test"], proxy=["sub.a.test"], reject=["ads.a.test"]),
                         dict(direct=["xa.test"], proxy=["a.test"]),
                         dict(direct=["myopenai.com"], proxy=["api.openai.com"], reject=["ads.openai.com"])):
                with self.subTest(good=good):
                    parse(**good)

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

        sr = builder.build_shadowrocket_conf(cfg)
        self.assertIn("DOMAIN-SUFFIX,ads.example.net,REJECT", sr)
        self.assertIn("DOMAIN-SUFFIX,tracker.example.net,REJECT", sr)

        # Empty lists must still produce valid JS, CONF, and VERSION.md without dangling keys
        empty_cfg = {"direct_domains": [], "proxy_domains": [], "reject_domains": []}
        empty_js = builder.build_clash_verge_script(empty_cfg)
        empty_sr = builder.build_shadowrocket_conf(empty_cfg)
        manifest = builder.build_version_manifest(empty_cfg, empty_js, empty_sr)
        self.assertIn(builder.source_version(empty_cfg), manifest)


class TemplateTests(unittest.TestCase):
    def test_slots_must_match_values_exactly(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "t.js"
            path.write_text("a(__A__); b(__B_C__); x.__proto__;", "utf8")
            # Inserted text is not scanned again.
            self.assertEqual(builder.render_template(path, {"A": "__B_C__", "B_C": r"\1"}),
                             r"a(__B_C__); b(\1); x.__proto__;")
            for values in ({"A": "1"}, {"A": "1", "B_C": "2", "D": "3"}):
                with self.subTest(values=values), self.assertRaises(ValueError):
                    builder.render_template(path, values)
            path.write_text("__A__ __A__", "utf8")
            with self.assertRaises(ValueError):
                builder.render_template(path, {"A": "1"})


class GeneratedDistRegressionTests(unittest.TestCase):
    def test_domain_samples_cover_ai_pins(self):
        services = json.loads((ROOT / "tests/service_domains.json").read_text("utf8"))
        self.assertEqual(set(services), {"domestic", "overseas", "ai"})
        hosts = [host for group in services.values() for host in group]
        self.assertTrue(all(builder.VALID_DOMAIN_RE.fullmatch(host) for host in hosts))
        self.assertGreaterEqual(len(hosts), 150)
        self.assertEqual(len(hosts), len(set(hosts)))
        for suffix in builder.AI_SUFFIXES:
            self.assertTrue(any(h == suffix or h.endswith("." + suffix) for h in services["ai"]), suffix)

    @classmethod
    def setUpClass(cls) -> None:
        cls.cfg = builder.parse_custom_yaml(builder.CUSTOM_YAML)
        cls.dist = ROOT / "dist"

    def _read(self, rel: str) -> str:
        return (self.dist / rel).read_text(encoding="utf-8")

    def test_dist_contains_only_three_client_outputs_and_matches_builder(self) -> None:
        js_text = builder.build_clash_verge_script(self.cfg)
        sr_text = builder.build_shadowrocket_conf(self.cfg)
        manifest = builder.build_version_manifest(self.cfg, js_text, sr_text)
        expected = {
            "clash-verge/Script.js": js_text,
            "shadowrocket/rules.conf": sr_text,
            "VERSION.md": manifest,
        }
        actual_files = {p.relative_to(self.dist).as_posix() for p in self.dist.rglob("*") if p.is_file()}
        self.assertEqual(actual_files, set(expected))
        for rel, content in expected.items():
            self.assertEqual(
                (self.dist / rel).read_bytes(),
                content.encode("utf8"),
                f"dist/{rel} is out of date; run `python -W error scripts/build.py`",
            )

    def test_version_metadata_and_active_markers_are_consistent(self) -> None:
        js = self._read("clash-verge/Script.js")
        sr = self._read("shadowrocket/rules.conf")
        manifest = self._read("VERSION.md")

        js_meta = builder.extract_version_info(js)
        sr_meta = builder.extract_version_info(sr)
        expected_src = builder.source_version(self.cfg)

        self.assertEqual(js_meta["source_version"], expected_src)
        self.assertEqual(sr_meta["source_version"], expected_src)
        self.assertIn(js_meta["rules_version"][:8], js_meta["active_marker"])
        self.assertIn(sr_meta["rules_version"][:8], sr_meta["active_marker"])
        self.assertIn(expected_src, js_meta["active_marker"])
        self.assertIn(expected_src, sr_meta["active_marker"])

        self.assertIn(f'"{js_meta["active_marker"]}"', js)
        sr_rules = sr.split("[Rule]\n", 1)[1].split("[Host]", 1)[0].strip().splitlines()
        self.assertEqual(sr_rules[:3], ["DST-PORT,853,REJECT", "DST-PORT,53,REJECT", sr_meta["active_marker"]])

        for token in (
            expected_src,
            js_meta["rules_version"],
            js_meta["active_marker"],
            sr_meta["rules_version"],
            sr_meta["active_marker"],
        ):
            self.assertIn(token, manifest)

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

    def test_shadowrocket_update_url_is_not_a_rule_set(self) -> None:
        profile = self._read("shadowrocket/rules.conf")
        self.assertIn("update-url = " + builder.SHADOWROCKET_UPDATE_URL, profile)
        rules = profile.split("[Rule]\n", 1)[1].split("[Host]", 1)[0].splitlines()
        urls = [line.split(",")[1] for line in rules if line.startswith(("DOMAIN-SET,", "RULE-SET,"))]
        self.assertCountEqual(urls, builder.SHADOWROCKET_RULES_URLS.values())
        self.assertNotIn(builder.SHADOWROCKET_UPDATE_URL, urls)
        self.assertEqual(sum(line.startswith("DOMAIN-SET,") for line in rules), 2)

    def test_shared_overseas_pins(self) -> None:
        js = self._read("clash-verge/Script.js")
        sr = self._read("shadowrocket/rules.conf")
        for domain in builder.AI_SUFFIXES:
            self.assertLess(js.index("DOMAIN-SUFFIX," + domain + ",PROXY"), js.index("GEOIP,CN,"))
            self.assertLess(sr.index("DOMAIN-SUFFIX," + domain + ",PROXY"), sr.index("GEOIP,CN,"))

    def test_clash_verge_p0_gates(self) -> None:
        js = self._read("clash-verge/Script.js")
        self.assertNotIn("geosite:private,+.", js)
        geoip_idx = js.find("GEOIP,CN,DIRECT,no-resolve")
        ipv6_reject_idx = js.find("IP-CIDR6,::/0,REJECT,no-resolve")
        self.assertNotEqual(geoip_idx, -1)
        self.assertNotEqual(ipv6_reject_idx, -1)
        self.assertGreater(
            ipv6_reject_idx,
            geoip_idx,
            "IP-CIDR6,::/0,REJECT must come AFTER GEOIP,CN,DIRECT so domestic CN IPv6 PCDN works",
        )

        self.assertNotIn("proxy-server-nameserver-policy", js)
        self.assertNotIn("group.use", js)
        self.assertNotIn("ensureDirectTag", js)
        self.assertNotIn("AI 专用", js)
        self.assertNotIn('healthGroup(', js)
        self.assertNotIn('www.gstatic.com/generate_204', js)
        self.assertIn('"direct-nameserver-follow-policy": true', js)
        # macOS/FlClash TUN compatibility: must NOT hardcode non-utun device name or mtu: 1500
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

    def test_shadowrocket_p0_gates_and_ipv6_order(self) -> None:
        sr = self._read("shadowrocket/rules.conf")
        self.assertIn("hijack-dns = *:53", sr)
        self.assertIn("https://1.1.1.1/dns-query#proxy", sr)
        self.assertIn("ipv6 = true", sr)
        self.assertIn("bytevcloudapi.com", sr)
        self.assertIn("byteicdn.com", sr)
        self.assertIn("captive.apple.com", sr)
        self.assertIn("time-ios.apple.com", sr)
        # Public repo enables native Shadowrocket auto-update via update-url
        self.assertIn(f"update-url = {builder.SHADOWROCKET_UPDATE_URL}", sr)

        for i, line in enumerate(sr.splitlines(), 1):
            s = line.strip()
            if s.startswith(("IP-CIDR,", "IP-CIDR6,", "GEOIP,")):
                self.assertTrue(s.endswith(",no-resolve"), f"Missing no-resolve at shadowrocket/rules.conf:{i}: {s}")
            self.assertNotIn("geoip/classical/private.list", s)

        geoip_idx = sr.find("GEOIP,CN,DIRECT,no-resolve")
        ipv6_reject_idx = sr.find("IP-CIDR6,::/0,REJECT,no-resolve")
        self.assertNotEqual(geoip_idx, -1)
        self.assertNotEqual(ipv6_reject_idx, -1)
        for req_v6 in (
            "IP-CIDR6,::1/128,DIRECT,no-resolve",
            "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
            "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
            "IP-CIDR6,ff00::/8,DIRECT,no-resolve",
        ):
            pos = sr.find(req_v6)
            self.assertNotEqual(pos, -1, f"Missing {req_v6}")
            self.assertLess(pos, ipv6_reject_idx)
        self.assertGreater(ipv6_reject_idx, geoip_idx)

    def test_read_only_ci_on_changes(self):
        workflows = ROOT / ".github/workflows"
        self.assertEqual([p.name for p in workflows.glob("*.y*ml")], ["build.yml"])
        wf = (workflows / "build.yml").read_text("utf8")
        events = wf.split("\non:\n", 1)[1].split("\n\n", 1)[0]
        self.assertEqual(re.findall(r"^  (\w+):", events, re.M), ["push", "pull_request"])
        self.assertIn("push:\n    branches:\n      - main", events)
        self.assertNotIn(": write", wf)
        for required in ("  guard-tests:", "  build:", "scripts/check_public.py --base",
                         "scripts/ci_assets.py", "unittest discover", "dist/shadowrocket/rules.conf"):
            self.assertIn(required, wf)
        self.assertIn("/main/", builder.SHADOWROCKET_UPDATE_URL)
        for tool in ("Sync-VergeScript.ps1", "Test-VergeScriptSync.ps1"):
            content = (ROOT / "tools" / tool).read_text("utf8")
            self.assertIn("origin/main", content)
            self.assertNotIn("origin/stable", content)


if __name__ == "__main__":
    unittest.main()
