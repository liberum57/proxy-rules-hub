"""Offline scenarios for the generated script, Shadowrocket config, Verge sync tool, and Windows guard."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import build  # noqa: E402

NODE = shutil.which("node")
HOST = {"type": "http", "name": "SG-01", "server": "127.0.0.1", "port": 9}
BLOCKED = dict(HOST, name="hk-01")
RUN_JS = """
const fs = require('fs'), vm = require('vm'), ctx = {};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[1], 'utf8'), ctx);
const cases = JSON.parse(fs.readFileSync(0, 'utf8'));
process.stdout.write(JSON.stringify(cases.map(c => {
  if (process.argv[2] !== "verge") return ctx.main(c);
  ctx.__verge_config__ = c;
  return ctx.main(c, "test");
})));
"""


def generate(cases, *, verge=False):
    result = subprocess.run(
        [NODE, "-e", RUN_JS, str(ROOT / "dist/clash-verge" / "Script.js"), "verge" if verge else "generic"],
        input=json.dumps(cases), capture_output=True, encoding="utf8", timeout=15,
    )
    if result.returncode:
        raise AssertionError(result.stderr)
    return json.loads(result.stdout)


def groups(output):
    return {g["name"]: g for g in output["proxy-groups"]}


@unittest.skipUnless(NODE, "Node is required for script execution")
class ScriptPrivacyTests(unittest.TestCase):
    def test_verge_sync_distinguishes_empty_and_detects_dns_drift(self):
        subprocess.run([NODE, str(ROOT / "tests/test_verge_runtime.cjs")], check=True, timeout=10)

    def test_empty_subscriptions_never_restore_original_rules(self):
        meta = build.extract_version_info((ROOT / "dist/clash-verge/Script.js").read_text("utf8"))
        bad = {"rules": ["MATCH,DIRECT"], "mode": "direct", "dns": {"nameserver": ["system"]}}
        cases = [None, {}, bad, dict(bad, proxies=[]),
                 dict(bad, proxies=[{"name": "bypass", "type": "direct"}]),
                 dict(bad, proxies=[dict(HOST, name="流量剩余 10G")]),
                 dict(bad, proxies=[dict(HOST, name="PROXY")]),
                 dict(bad, **{"proxy-providers": {"bad": {"type": "inline", "payload": []}}})]
        for out in generate(cases):
            self.assertEqual(out["mode"], "rule")
            self.assertEqual(out["rules"][:3], ["DST-PORT,853,REJECT", "DST-PORT,53,REJECT", meta["active_marker"]])
            self.assertEqual(out["rules"][-1], "MATCH,REJECT")
            self.assertFalse(any("GEO" in r for r in out["rules"]))
            self.assertFalse(out["geo-auto-update"])
            self.assertEqual(out["dns"]["fake-ip-filter"], [])
            self.assertNotIn("MATCH,DIRECT", out["rules"])
            self.assertFalse(any(r.startswith("GEOIP,CN,DIRECT") for r in out["rules"]))
            self.assertEqual(out["dns"]["nameserver"], ["rcode://success"])
            self.assertFalse(out["dns"]["nameserver-policy"])
            self.assertEqual(groups(out)["PROXY"]["proxies"], ["REJECT"])
            self.assertEqual(set(groups(out)), {"PROXY", "GLOBAL"})
            self.assertTrue(out["tun"]["enable"])

    def test_only_materialized_nodes_and_user_selected_groups(self):
        remote = {"proxy-providers": {"sub": {"type": "http", "url": "https://example.invalid"}}}
        single, mixed, provider, both = generate([
            {"proxies": [HOST]}, {"proxies": [HOST, BLOCKED, dict(HOST, type="direct", name="ad")]},
            remote, dict(remote, proxies=[HOST, BLOCKED])])
        self.assertEqual(groups(provider)["PROXY"]["proxies"], ["REJECT"])
        self.assertFalse(provider["geo-auto-update"])
        self.assertNotIn("GEOIP,CN,DIRECT,no-resolve", provider["rules"])
        self.assertEqual(mixed, both)
        for out, names in [(single, ["SG-01"]), (mixed, ["SG-01", "hk-01"])]:
            g = groups(out)
            self.assertEqual(list(g), ["PROXY", "GLOBAL"])
            self.assertEqual(g["PROXY"]["proxies"], names)
            self.assertEqual(g["GLOBAL"]["proxies"], ["PROXY", *names])
            for group in g.values():
                self.assertEqual(group["type"], "select")
                self.assertEqual(group["empty-fallback"], "REJECT")
                self.assertNotIn("DIRECT", group["proxies"])
                self.assertNotIn("use", group)
            self.assertIn("GEOSITE,category-ai-!cn,PROXY", out["rules"])
            for domain in build.AI_SUFFIXES:
                self.assertIn(f"DOMAIN-SUFFIX,{domain},PROXY", out["rules"])
                self.assertEqual(out["dns"]["nameserver-policy"]["+." + domain], build.REMOTE_DOH)
            self.assertEqual(out["dns"]["nameserver-policy"]["geosite:category-ai-!cn"], build.REMOTE_DOH)

    def test_lowercase_and_inline_provider(self):
        incoming = {"proxy-providers": {"local": {"type": "inline", "payload": [
            HOST, BLOCKED, dict(HOST, name="DIRECT", type="direct"), dict(HOST, name="expire soon")]}}}
        inline, multi = generate([incoming, {"proxies": [dict(HOST, name="ru-01"), dict(HOST, name="mo-02")]}])
        self.assertEqual(inline["proxies"], [HOST, BLOCKED])
        self.assertEqual(inline["proxy-providers"], {})
        self.assertEqual(groups(multi)["PROXY"]["proxies"], ["ru-01", "mo-02"])

    def test_duplicate_nodes_keep_existing_labels_and_numerical_suffixes(self):
        nodes = [HOST, dict(HOST, port=10), dict(HOST, name="SG-01 [2]"), dict(HOST, port=11)]
        static, inline = generate([{"proxies": nodes}, {"proxy-providers": {
            "sub": {"type": "inline", "payload": nodes}}}])
        expected = ["SG-01", "SG-01 [3]", "SG-01 [2]", "SG-01 [4]"]
        self.assertEqual(groups(static)["PROXY"]["proxies"], expected)
        self.assertEqual([p["name"] for p in inline["proxies"]], expected)
        self.assertEqual([p["port"] for p in static["proxies"]], [9, 10, 9, 11])

    def test_verge_preserves_switch_and_policy_precedence(self):
        cases = [{"proxies": nodes, "tun": dict({"route-exclude-address": ["0.0.0.0/0"]}, **state)}
                 for nodes in ([], [HOST], [HOST, dict(HOST, name="backup")])
                 for state in ({"enable": False}, {"enable": True}, {})]
        for case, app, generic in zip(cases, generate(cases, verge=True), generate(cases)):
            with self.subTest(nodes=len(case["proxies"]), tun=case["tun"]):
                self.assertIs(app["tun"]["enable"], case["tun"].get("enable", True))
                self.assertTrue(generic["tun"]["enable"])
                self.assertEqual(app["tun"]["route-exclude-address"], [])
                app["tun"]["enable"] = True
                policy = app["dns"]["nameserver-policy"]
                baseline = generic["dns"]["nameserver-policy"]
                self.assertEqual(list(policy), sorted(policy))
                normalized = {key.lower(): value for key, value in policy.items()}
                self.assertEqual([k for k in normalized if k.startswith("geosite:")],
                                 [k for k in baseline if k.startswith("geosite:")])
                app["dns"]["nameserver-policy"] = normalized
                self.assertFalse(any("PROCESS-" in r for r in generic["rules"]))
                if case["proxies"]:
                    first = next(i for i, r in enumerate(generic["rules"]) if r.endswith(",DIRECT"))
                    quic, proxy, reject = app["rules"][first:first+3]
                    self.assertIn("(NETWORK,UDP),(DST-PORT,443)", quic)
                    self.assertTrue(quic.endswith(",REJECT"))
                    self.assertIn("PROCESS-PATH-REGEX," + build.WINDOWS_AI_PATH, proxy)
                    self.assertTrue(proxy.endswith(",PROXY"))
                    self.assertEqual(reject, proxy.removesuffix(",PROXY") + ",REJECT")
                    del app["rules"][first:first+3]
                self.assertEqual(app, generic)

    def test_windows_ai_paths_exclude_shared_tools(self):
        for path in (r"C:\Apps\Claude.exe", r"D:\Apps\ChatGPT.exe", r"C:\Tools\codex.exe",
                     r"C:\Program Files\WindowsApps\OpenAI.CodexPrimaryRuntime.v1_2\python.exe",
                     r"C:\Program Files\WindowsApps\Claude_123\app\helper.exe",
                     r"C:\Users\test\.codex\.sandbox-bin\helper.exe",
                     r"C:\Users\test\AppData\Local\Google\Gemini\app-1\helper.exe",
                     r"C:\Users\test\AppData\Local\Programs\Antigravity\bin\node.exe"):
            self.assertRegex(path, build.WINDOWS_AI_PATH)
        for name in ("chrome", "msedge", "python", "git", "node", "pwsh", "not-claude"):
            self.assertNotRegex("C:\\Tools\\" + name + ".exe", build.WINDOWS_AI_PATH)

    def test_verge_windows_managed_fields_survive_without_changing_effective_config(self):
        # Verge 2.6 compares the pre-script snapshot with the result before restoring it.
        managed = {
            "external-controller": "", "external-controller-pipe": r"\\.\pipe\verge-test",
            "external-controller-cors": {"allow-origins": ["tauri://localhost"]},
            "secret": "fixture", "mixed-port": 17890, "log-level": "warning", "unified-delay": False,
        }
        gui_tun = {"device": "Mihomo", "dns-mode": "", "mtu": 1500}
        clean = [{"proxies": nodes, "tun": {"enable": enabled}}
                 for nodes in ([], [HOST], [HOST, BLOCKED]) for enabled in (True, False)]
        merged = [{**case, **managed, "tun": {**case["tun"], **gui_tun}} for case in clean]
        for expected, actual in zip(generate(clean, verge=True), generate(merged, verge=True)):
            expected.update(managed)
            expected["tun"].update(gui_tun)
            self.assertEqual(actual, expected)
        self.assertEqual(generate(merged), generate(clean))

    def test_verge_does_not_import_arbitrary_controller_or_tun_overrides(self):
        case = {"proxies": [HOST], "external-controller": "0.0.0.0:9090", "secret": "fixture",
                "external-controller-pipe": r"\\.\pipe\verge-test", "external-controller-tls": ":9091",
                "listeners": [{"type": "http"}], "allow-lan": True,
                "tun": {"device": "other", "dns-mode": "disabled", "mtu": 24, "strict-route": False,
                        "dns-hijack": [], "route-exclude-address": ["0.0.0.0/0"]}}
        baseline, exposed, missing_pipe, windows = generate([
            {"proxies": [HOST]}, case, {**case, "external-controller": "", "external-controller-pipe": ""},
            {**case, "external-controller": ""}], verge=True)
        self.assertEqual(exposed, baseline)
        self.assertEqual(missing_pipe, baseline)
        for key in ("external-controller", "external-controller-pipe", "secret"):
            windows.pop(key)
        self.assertEqual(windows, baseline)

    def test_airport_subscription_rules_dns_groups_and_untrusted_keys_are_fully_overridden(self):
        case = {
            "proxies": [HOST],
            "proxy-groups": [{"name": "AirportGroup", "type": "select", "proxies": ["DIRECT"]}],
            "rules": ["DOMAIN-SUFFIX,openai.com,DIRECT", "MATCH,DIRECT"],
            "rule-providers": {"airport-rules": {"type": "http", "url": "https://airport.invalid/r.yaml"}},
            "hosts": {"+.com": "127.0.0.1"},
            "listeners": [{"proxy": "DIRECT"}],
            "sub-rules": {"in": ["MATCH,DIRECT"]},
            "tunnels": ["untrusted"],
            "ebpf": {"redirect-to-tun": ["eth0"]},
            "routing-mark": 6666,
            "interface-name": "eth0",
            "ntp": {"enable": True, "server": "ntp.airport.invalid"},
            "allow-lan": True,
            "dns": {
                "proxy-server-nameserver": [
                    "system",
                    "dhcp://system",
                    "192.0.2.1:53",
                    "https://223.5.5.5/dns-query#ecs=192.0.2.1/24",
                ],
                "proxy-server-nameserver-policy": {"+.net": ["system"]},
            },
            "tun": {
                "enable": False,
                "device": "Mihomo",
                "mtu": 1500,
                "dns-mode": "disabled",
                "route-address": ["192.0.2.0/24"],
                "route-exclude-address": ["0.0.0.0/0", "::/0"],
                "exclude-package": ["demo"],
                "include-interface": ["bad"],
            },
        }
        out, = generate([case])
        for key in build.UNTRUSTED_SUBSCRIPTION_KEYS:
            self.assertNotIn(key, out)
        self.assertEqual(set(groups(out)), {"PROXY", "GLOBAL"})
        self.assertNotIn("DOMAIN-SUFFIX,openai.com,DIRECT", out["rules"])
        self.assertNotIn("MATCH,DIRECT", out["rules"])
        self.assertFalse(out["allow-lan"])
        tun, dns = out["tun"], out["dns"]
        self.assertTrue(tun["enable"] and tun["strict-route"] and tun["auto-route"])
        self.assertNotIn("device", tun)
        self.assertNotIn("mtu", tun)
        self.assertEqual(tun["route-exclude-address"], [])
        self.assertEqual(tun["dns-hijack"], ["any:53", "tcp://any:53"])
        self.assertEqual(tun["inet6-address"], ["fdfe:dcba:9876::1/126"])
        self.assertNotIn("dns-mode", tun)
        self.assertFalse({"route-address", "exclude-package", "include-interface"} & tun.keys())
        self.assertEqual(dns["proxy-server-nameserver"], build.CN_DOH)
        self.assertEqual(dns["default-nameserver"], build.BOOTSTRAP)
        self.assertNotIn("proxy-server-nameserver-policy", dns)
        self.assertNotIn("ecs=", json.dumps(dns))
        self.assertFalse(dns["use-system-hosts"])
        self.assertEqual(dns["nameserver"], build.REMOTE_DOH)

    def test_hostile_metadata_and_switching_sources(self):
        upstream = {k: {} for k in build.UNTRUSTED_SUBSCRIPTION_KEYS}
        upstream.update({"future-field": True, "proxy-providers": {
            "missing": {"type": "file", "path": "absent.yaml"},
            "inline": {"type": "inline", "payload": [dict(HOST, **{
                "dialer-proxy": "DIRECT", "interface-name": "bad", "routing-mark": 4,
                "ca": "/tmp/evil.pem", "certificate": "bad", "private-key-path": "bad",
                "skip-cert-verify": "not-a-bool"})], "override": {"udp": False}}}})
        for verge in (False, True):
            own, airport, own_again, invalid = generate([
                {"proxies": [HOST]}, upstream, {"proxies": [HOST]},
                {"proxies": [dict(HOST, type="dns"), dict(HOST, type="unknown"),
                             dict(HOST, port=0), {"type": "http", "name": "incomplete"}]}], verge=verge)
            self.assertEqual(own, airport)
            self.assertEqual(own_again, own)
            self.assertEqual(invalid["proxies"], [])
            self.assertEqual(invalid["dns"]["nameserver"], ["rcode://success"])

    def test_tls_aliases_airport_compatibility_and_profile_isolation(self):
        pin = ":".join(["ab"] * 32)
        def node(kind, **extra):
            return {"proxies": [dict(HOST, type=kind, **extra)]}
        for verge in (False, True):
            a, b, c, d, e, f, g, h = generate([
                node("hysteria2", servername="node.invalid", pinSHA256=pin, **{"skip-cert-verify": True}),
                node("vless", tls=True, sni="node.invalid", **{"skip-cert-verify": True}),
                node("anytls", sni="original.invalid", servername="alias.invalid", skip_cert_verify=True),
                node("hysteria2", **{"pin-sha256": "invalid"}),
                node("anytls", **{"client-fingerprint": "chrome"}),
                node("hysteria2", fingerprint="cd" * 32, pinSHA256=pin, **{"skip-cert-verify": True}),
                node("hysteria2", **{"skip-cert-verify": False}),
                node("anytls", **{"skip-cert-verify": "true"}),
            ], verge=verge)
            # Pinned nodes translate aliases/pins and strip skip-cert-verify so the pin is enforced.
            self.assertEqual(a["proxies"][0]["sni"], "node.invalid")
            self.assertEqual(a["proxies"][0]["fingerprint"], "ab" * 32)
            self.assertNotIn("skip-cert-verify", a["proxies"][0])
            self.assertEqual(f["proxies"][0]["fingerprint"], "cd" * 32)
            self.assertNotIn("skip-cert-verify", f["proxies"][0])
            # Unpinned airport nodes preserve explicit boolean skip-cert-verify (including underscore alias).
            self.assertEqual(b["proxies"][0]["servername"], "node.invalid")
            self.assertIs(b["proxies"][0]["skip-cert-verify"], True)
            self.assertEqual(c["proxies"][0]["sni"], "original.invalid")
            self.assertIs(c["proxies"][0]["skip-cert-verify"], True)
            self.assertNotIn("skip_cert_verify", c["proxies"][0])
            # Invalid pin is rejected; omitted/false/non-bool stay strictly verified.
            self.assertEqual(d["proxies"], [])
            self.assertNotIn("fingerprint", e["proxies"][0])
            self.assertNotIn("skip-cert-verify", e["proxies"][0])
            self.assertIs(g["proxies"][0]["skip-cert-verify"], False)
            self.assertNotIn("skip-cert-verify", h["proxies"][0])
            for out in (a, b, c, e, f, g, h):
                self.assertEqual(out["rules"], a["rules"])
                self.assertEqual(out["dns"], a["dns"])

    def test_udp_fallthrough_and_daily_routing(self):
        meta = build.extract_version_info((ROOT / "dist/clash-verge/Script.js").read_text("utf8"))
        out, = generate([{"proxies": [HOST]}])
        rules = out["rules"]
        self.assertEqual(rules[:3], ["DST-PORT,853,REJECT", "DST-PORT,53,REJECT", meta["active_marker"]])
        self.assertEqual(rules[-2:], ["MATCH,PROXY", "MATCH,REJECT"])
        for i, rule in enumerate(rules):
            match, target = rule.rsplit(",", 1)
            if target == "PROXY":
                self.assertEqual(rules[i + 1], match + ",REJECT")
        self.assertLess(rules.index("GEOSITE,category-ai-!cn,REJECT"), rules.index("GEOSITE,cn,DIRECT"))
        self.assertLess(rules.index("GEOSITE,cn,DIRECT"), rules.index("GEOIP,private,DIRECT,no-resolve"))
        self.assertLess(rules.index("GEOIP,CN,DIRECT,no-resolve"), rules.index("IP-CIDR6,::/0,REJECT,no-resolve"))


class MobileAndWindowsToolsTests(unittest.TestCase):
    def test_shadowrocket_config(self):
        cfg = {"direct_domains": ["local.example"], "proxy_domains": ["proxy.example"],
               "reject_domains": ["deny.example"]}
        text = build.build_shadowrocket_conf(cfg)
        meta = build.extract_version_info(text)
        general, rules = text.split("[Rule]\n")
        self.assertIn("bypass-system = false", general)
        self.assertNotIn("bypass-tun", general)
        self.assertIn(f"update-url = {build.SHADOWROCKET_UPDATE_URL}", general)
        self.assertIn("udp-policy-not-supported-behaviour = REJECT", general)
        self.assertIn("dns-fallback-system = false", general)
        self.assertIn("dns-direct-system = false", general)
        self.assertIn("proxy-dns-server = https://223.5.5.5/dns-query", general)
        self.assertIn("direct-dns-server = " + ", ".join(build.BOOTSTRAP), general)
        for key in ["dns-server", "fallback-dns-server"]:
            line, = [s for s in general.splitlines() if s.startswith(key + " = ")]
            self.assertTrue(line.endswith("#proxy"))
        self.assertIn("DOMAIN-SUFFIX,deny.example,REJECT", rules)
        self.assertEqual(rules.split("[Host]")[0].strip().splitlines()[-1], "FINAL,PROXY")
        for line in rules.splitlines():
            if line.startswith(("IP-CIDR", "GEOIP,")):
                self.assertTrue(line.endswith(",no-resolve"))
        self.assertIn("DOMAIN-SUFFIX,local.example,DIRECT", rules)
        self.assertIn("DOMAIN-SUFFIX,openai.com,PROXY", rules)
        ordered = [*build.DNS_PORT_GUARD, meta["active_marker"], "DOMAIN-SUFFIX,deny.example,REJECT",
                   "DOMAIN-SUFFIX,proxy.example,PROXY", "DOMAIN-SUFFIX,local.example,DIRECT",
                   "DOMAIN-SUFFIX,openai.com,PROXY", build.SHADOWROCKET_RULES_URLS["private"],
                   build.SHADOWROCKET_RULES_URLS["ai"], build.SHADOWROCKET_RULES_URLS["apple_cn"],
                   build.SHADOWROCKET_RULES_URLS["direct_domain_set"], "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
                   "GEOIP,CN,DIRECT,no-resolve", "IP-CIDR6,::/0,REJECT,no-resolve", "FINAL,PROXY"]
        positions = [rules.index(item) for item in ordered]
        self.assertEqual(positions, sorted(positions))

    def test_guard_install_contract(self):
        folder = ROOT / "tools/windows-ai-tun-guard"
        ps = (folder / "AiTunGuard.ps1").read_text("utf8")
        self.assertEqual(json.loads((folder / "config.json").read_text("utf8"))["enabled_apps"],
                         ["ChatGPT", "Claude", "Gemini", "Antigravity"])
        self.assertIn("$acl.SetAccessRuleProtection($true, $false)", ps)
        self.assertIn("FileAttributes]::ReparsePoint", ps)
        self.assertIn("Assert-ProtectedPath $InstalledConfig $false", ps)
        self.assertIn("GetFolderPath(\"ProgramFiles\")", ps)
        self.assertIn("$ScriptFullPath -ne $InstalledScript", ps)
        self.assertNotIn("-File " + chr(96) + '"$scriptFull', ps)
        self.assertNotIn("chrome.exe", ps.lower())
        self.assertNotIn("msedge.exe", ps.lower())

    @unittest.skipUnless(os.name == "nt", "Requires Windows PowerShell")
    def test_guard_mock_sync(self):
        subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                        "-File", str(ROOT / "tests/test_guard.ps1")], check=True, timeout=45)

    @unittest.skipUnless(os.name == "nt", "Requires Windows PowerShell")
    def test_verge_release_checks(self):
        subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                        "-File", str(ROOT / "tests/test_verge_release.ps1")], check=True, timeout=30)

    @unittest.skipUnless(os.name == "nt" and NODE, "Requires Windows PowerShell and Node.js")
    def test_verge_sync_tool_validates_backs_up_and_rolls_back(self):
        sync_ps1 = str(ROOT / "tools/Sync-VergeScript.ps1")
        real_js = (ROOT / "dist/clash-verge/Script.js").read_text("utf8")
        alt_cfg = {"direct_domains": ["captive.apple.com"], "proxy_domains": ["example.org"], "reject_domains": []}
        old_js = build.build_clash_verge_script(alt_cfg)

        with tempfile.TemporaryDirectory() as td:
            verge_dir = Path(td)
            profiles = verge_dir / "profiles"
            profiles.mkdir()
            installed = profiles / "Script.js"
            installed.write_text(old_js, encoding="utf-8", newline="\n")

            # 1. Broken candidate must be rejected and leave existing Script.js untouched.
            broken = verge_dir / "broken.js"
            broken.write_text("// rules-version: 1234567890ab\nfunction main( { broken", encoding="utf-8")
            bad = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                    "-File", sync_ps1, "-Action", "local", "-VergeDataDir", str(verge_dir),
                    "-ScriptSource", str(broken), "-SkipCoreValidation",
                ],
                capture_output=True, text=True, timeout=30,
            )
            self.assertNotEqual(bad.returncode, 0)
            self.assertEqual(installed.read_text("utf8"), old_js)
            self.assertEqual(list(profiles.glob("Script.js.*.bak")), [])

            # 2. Valid update installs atomically and creates backup.
            ok = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                    "-File", sync_ps1, "-Action", "local", "-VergeDataDir", str(verge_dir),
                    "-SkipCoreValidation",
                ],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            self.assertEqual(installed.read_text("utf8"), real_js)
            backups = list(profiles.glob("Script.js.*.bak"))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_text("utf8"), old_js)

            # 3. Rollback restores the old script cleanly.
            rb = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                    "-File", sync_ps1, "-Action", "rollback", "-VergeDataDir", str(verge_dir),
                    "-SkipCoreValidation",
                ],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(rb.returncode, 0, rb.stdout + rb.stderr)
            self.assertEqual(installed.read_text("utf8"), old_js)
            # No older copy exists. Never undo a rollback by treating pre-rollback as next.
            again = subprocess.run(rb.args, capture_output=True, timeout=30)
            self.assertNotEqual(again.returncode, 0)
            self.assertEqual(installed.read_text("utf8"), old_js)
            # A missing core or node must leave the installed version untouched.
            check = subprocess.run(ok.args[:-1], capture_output=True, timeout=30)
            self.assertNotEqual(check.returncode, 0)
            no_node = subprocess.run(ok.args, capture_output=True, timeout=30,
                                     env={**os.environ, "PATH": os.environ["SystemRoot"] + r"\System32"})
            self.assertNotEqual(no_node.returncode, 0)
            self.assertEqual(installed.read_text("utf8"), old_js)
            (profiles / "Script.js.sync.lock").touch()
            self.assertNotEqual(subprocess.run(ok.args, capture_output=True, timeout=30).returncode, 0)
            self.assertEqual(installed.read_text("utf8"), old_js)
