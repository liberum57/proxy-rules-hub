"""Optional real-core tests. Use only synthetic nodes, local geodata and loopback."""
from contextlib import contextmanager
import json
import http.client
import http.server
import threading
import urllib.parse
import os
from pathlib import Path
import shutil
import socket
import struct
import sys
import subprocess
import tempfile
import time
import unittest

from test_privacy import BLOCKED, HOST, NODE, ROOT, generate
import build

CORE = os.environ.get("MIHOMO_BIN") or shutil.which("mihomo")
DATA = Path(os.environ.get("MIHOMO_DATA", Path(os.environ.get("APPDATA", "")) /
                           "io.github.clash-verge-rev.clash-verge-rev"))
CORE_SERVICES = json.loads((ROOT / "tests/service_domains.json").read_text("utf8"))
EXTRA_SERVICES = json.loads((ROOT / "tests/extended_domains.json").read_text("utf8"))
if not CORE and os.name == "nt":
    installed = Path("D:/Apps/Clash Verge/verge-mihomo.exe")
    if installed.is_file():
        CORE = str(installed)
HAS_GEODATA = all((DATA / name).is_file() for name in ("geosite.dat", "geoip.dat"))
if os.environ.get("REQUIRE_MIHOMO_TESTS") == "1" and not (CORE and NODE and HAS_GEODATA):
    raise RuntimeError("Native Mihomo tests require the core, Node and both Geo data files")
FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def service_cases():
    for extra, services in ((False, CORE_SERVICES), (True, EXTRA_SERVICES)):
        for category, hosts in services.items():
            for host in hosts:
                yield host, category == "domestic", extra


def bind(udp=False):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(1.2)
    return sock


@unittest.skipUnless(CORE and NODE, "Set MIHOMO_BIN to run native tests")
class RealCoreTests(unittest.TestCase):
    @unittest.skipUnless(HAS_GEODATA,
                         "Set MIHOMO_DATA to local geodata for offline validation")
    def test_generated_config_syntax(self):
        with tempfile.TemporaryDirectory() as td:
            for f in ("geosite.dat", "geoip.dat", "Country.mmdb", "ASN.mmdb"):
                if (DATA / f).is_file():
                    shutil.copyfile(DATA / f, Path(td) / f)
            cfg_file = Path(td) / "test.yaml"

            def check(text):
                cfg_file.write_text(text, "utf8")
                result = subprocess.run([CORE, "-t", "-d", td, "-f", str(cfg_file)], cwd=td, timeout=12,
                                        capture_output=True, creationflags=FLAGS)
                self.assertEqual(result.returncode, 0, (result.stdout + result.stderr).decode("utf8", "replace"))

            fixtures = [{"proxies": [HOST]}, {"proxies": [HOST, BLOCKED]}, {"proxies": [HOST, dict(HOST, port=10)]},
                        {"proxies": [BLOCKED]}, {"proxies": [], "rules": ["MATCH,DIRECT"]},
                        {"proxy-providers": {"local": {"type": "inline", "payload": [BLOCKED]}}}]
            for out in generate(fixtures):
                out["geo-auto-update"] = False
                out["geox-url"] = {key: "http://127.0.0.1:9/" + key for key in out["geox-url"]}
                # -t validates the full TUN block without activating it.
                check(json.dumps(out, ensure_ascii=False))

    def test_empty_subscription_without_geodata(self):
        out, = generate([{"rules": ["MATCH,DIRECT"]}])
        with tempfile.TemporaryDirectory() as td:
            out["geox-url"] = {key: "http://127.0.0.1:9/" + key for key in out["geox-url"]}
            cfg = Path(td) / "empty.yaml"
            cfg.write_text(json.dumps(out, ensure_ascii=False), "utf8")
            check = subprocess.run([CORE, "-t", "-d", td, "-f", str(cfg)], cwd=td,
                                   capture_output=True, timeout=8, creationflags=FLAGS)
            self.assertEqual(check.returncode, 0, check.stdout + check.stderr)

    @contextmanager
    def run_loopback_core(self, directory, **overrides):
        with bind() as holder:
            port = holder.getsockname()[1]
        cfg = {"socks-port": port, "bind-address": "127.0.0.1", "allow-lan": False,
               "mode": "rule", "log-level": "debug", "ipv6": False, "tun": {"enable": False},
               "dns": {"enable": False}, **overrides}
        probe = b"core-ready.invalid"
        cfg["rules"] = ["DOMAIN,core-ready.invalid,REJECT", *cfg["rules"]]
        path = Path(directory) / "loopback.yaml"
        path.write_text(json.dumps(cfg), "utf8")
        log_path = Path(directory) / "core.log"
        with log_path.open("wb") as log:
            proc = subprocess.Popen([CORE, "-d", directory, "-f", str(path)], cwd=directory,
                                    stdout=log, stderr=subprocess.STDOUT, creationflags=FLAGS)
            try:
                deadline = time.monotonic() + 12
                while time.monotonic() < deadline and proc.poll() is None:
                    try:
                        # The listener accepts before the tunnel dispatches its
                        # first connection. Wait for a real route decision.
                        with self.open_socks(port) as conn:
                            self.send_socks_connect(conn, bytes([3, len(probe)]) + probe, 80)
                            conn.sendall(b"ready")
                            observed = False
                            for _ in range(10):
                                observed = any(probe in line and b"using REJECT" in line
                                               for line in log_path.read_bytes().splitlines())
                                if observed:
                                    break
                                time.sleep(0.025)
                            if observed:
                                break
                    except OSError:
                        pass
                    time.sleep(0.05)
                else:
                    self.fail(log_path.read_bytes())
                yield port, log_path
            finally:
                if proc.poll() is None:
                    proc.terminate()
                proc.wait(timeout=5)

    def wait_for_route(self, log_path, *markers):
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            logs = log_path.read_bytes()
            if any(all(marker in line for marker in markers) for line in logs.splitlines()):
                return
            time.sleep(0.025)
        self.fail(log_path.read_bytes())

    @contextmanager
    def open_socks(self, port):
        with socket.create_connection(("127.0.0.1", port), timeout=2) as conn:
            conn.sendall(bytes([5, 1, 0]))
            self.assertEqual(conn.recv(2), bytes([5, 0]))
            yield conn

    def send_socks_udp(self, conn, sender, target_port, payload, address=None):
        conn.sendall(bytes([5, 3, 0, 1]) + bytes(6))
        reply = conn.recv(32)
        self.assertEqual(reply[:4], bytes([5, 0, 0, 1]))
        udp_port = int.from_bytes(reply[8:10], "big")
        packet = bytes(3) + (address or (bytes([1]) + socket.inet_aton("127.0.0.1")))
        packet += target_port.to_bytes(2, "big") + payload
        sender.sendto(packet, ("127.0.0.1", udp_port))

    def send_socks_connect(self, conn, address, target_port):
        conn.sendall(bytes([5, 1, 0]) + address + target_port.to_bytes(2, "big"))

    def test_preferred_node_failure_and_recovery(self):
        # The fake HTTP proxies answer the probe themselves and never forward it.
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_CONNECT(self):
                self.connection.settimeout(2)
                if self.server.offline.is_set():
                    self.send_error(503)
                    return
                self.send_response(200, "Connection established")
                self.end_headers()
                self.handle_one_request()

            def do_GET(self):
                self.send_response(503 if self.server.offline.is_set() else 204)
                self.send_header("Connection", "close")
                self.end_headers()
                self.close_connection = True

            do_HEAD = do_GET

        def local_proxy():
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            server.offline = threading.Event()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            return server

        first, second = local_proxy(), local_proxy()
        nodes = [dict(HOST, port=server.server_port, name=name)
                 for server, name in [(first, "first"), (second, "second")]]
        out, = generate([{"proxies": nodes}])
        groups = out["proxy-groups"]
        for group in groups:
            if group["type"] in ("url-test", "fallback"):
                group.update(url="http://127.0.0.1:9/generate_204", interval=1, lazy=False, timeout=800)
        with bind() as api:
            ctl = api.getsockname()[1]
        opts = {"external-controller": f"127.0.0.1:{ctl}", "proxy-groups": groups}
        path = "/proxies/" + urllib.parse.quote("故障转移")
        def wait_for(expected):
            end = time.monotonic() + 9
            last = None
            while time.monotonic() < end:
                c = http.client.HTTPConnection("127.0.0.1", ctl, timeout=1)
                try:
                    c.request("GET", path)
                    last = json.load(c.getresponse())["now"]
                    if last == expected:
                        return
                finally:
                    c.close()
                time.sleep(.15)
            self.fail(f"Expected {expected}, got {last}")

        with tempfile.TemporaryDirectory() as td:
            with self.run_loopback_core(td, rules=out["rules"][-2:], proxies=nodes, **opts):
                wait_for("first")
                def selected(choice=None):
                    c = http.client.HTTPConnection("127.0.0.1", ctl, timeout=2)
                    try:
                        if choice is not None:
                            c.request("PUT", "/proxies/PROXY", json.dumps({"name": choice}))
                            self.assertEqual(c.getresponse().status, 204)
                        else:
                            c.request("GET", "/proxies/PROXY")
                            return json.load(c.getresponse())["now"]
                    finally:
                        c.close()
                self.assertEqual(selected(), "REJECT")
                selected("first")
                first.offline.set()
                wait_for("second")
                self.assertEqual(selected(), "first")
                selected("second")
                first.offline.clear()
                wait_for("first")
                self.assertEqual(selected(), "second")

    def test_unsupported_udp_fails_closed(self):
        generated, = generate([{"proxies": [HOST]}])
        generated["proxy-groups"][0]["proxies"] = [HOST["name"]]  # explicit manual selection
        tail = generated["rules"][-2:]
        # The positive control dials a loopback UDP listener. On Linux pin
        # the outbound socket to lo, independently of the runner's uplink.
        outbound = {"interface-name": "lo"} if sys.platform.startswith("linux") else {}
        # Isolate the tail since daily routing explicitly allows local addresses.
        for rules, delivered in [(tail[:1], True), (tail, False)]:
            with tempfile.TemporaryDirectory() as td, bind(True) as dest, bind(True) as sender:
                with self.run_loopback_core(td, rules=rules, proxies=[HOST],
                                            **outbound, **{"proxy-groups": [generated["proxy-groups"][0]]}) as (port, log_path):
                    with self.open_socks(port) as conn:
                        payload = b"local-guard-test"
                        self.send_socks_udp(conn, sender, dest.getsockname()[1], payload)
                        self.wait_for_route(log_path, b"[UDP]", b"using DIRECT" if delivered else b"using REJECT")
                        if delivered:
                            try:
                                self.assertEqual(dest.recv(1024), payload)
                            except socket.timeout:
                                self.fail(log_path.read_bytes())
                        else:
                            with self.assertRaises(socket.timeout):
                                dest.recv(1024)
                self.assertIn(b"using DIRECT" if delivered else b"using REJECT", log_path.read_bytes())

    def test_unintercepted_dns_ports_reject_before_direct(self):
        generated, = generate([{"proxies": [HOST]}])
        rules = generated["rules"][:2] + ["IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", "MATCH,REJECT"]
        with tempfile.TemporaryDirectory() as td, bind(True) as sender:
            with self.run_loopback_core(td, rules=rules) as (port, log_path):
                for dst in (53, 853):
                    marker = f"DstPort({dst})".encode()
                    with self.open_socks(port) as conn:
                        self.send_socks_connect(conn, bytes([1]) + socket.inet_aton("127.0.0.1"), dst)
                        conn.sendall(b"test")
                        self.wait_for_route(log_path, b"[TCP]", marker, b"using REJECT")
                    with self.open_socks(port) as conn:
                        self.send_socks_udp(conn, sender, dst, b"local-dns-port-test")
                        self.wait_for_route(log_path, b"[UDP]", marker, b"using REJECT")

    @contextmanager
    def service_case(self, extra, **case):
        # New probes are strict locally and on push/manual runs. Daily jobs keep
        # the existing alert surface. Do not publish raw core logs in summaries.
        with self.subTest(**case):
            try:
                yield
            except (AssertionError, OSError):
                if not extra or os.getenv("GITHUB_EVENT_NAME") != "schedule":
                    raise
                message = "Extended Mihomo check failed: " + ", ".join(f"{k}={v}" for k, v in case.items())
                print("::warning::" + message)
                if os.getenv("GITHUB_STEP_SUMMARY"):
                    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf8") as out:
                        print("- " + message, file=out)

    @unittest.skipUnless(HAS_GEODATA, "Needs local Geo data")
    def test_public_geodata_routes_and_custom_private_exception(self):
        cfg = build.parse_custom_yaml(build.CUSTOM_YAML)
        cfg["reject_domains"].append("router.lan")
        # The Steam exception was already a required TCP probe before expansion.
        cases = [(host, "DOMESTIC" if domestic else "OVERSEAS", extra and host != "steamusercontent.com")
                 for host, domestic, extra in service_cases()]
        meta = build.extract_version_info((ROOT / "dist/clash-verge/Script.js").read_text("utf8"))
        marker_host = meta["active_marker"].split(",")[1]
        cases.extend([("router.lan", "REJECT", False), ("printer.lan", "DOMESTIC", False),
                      (marker_host, "REJECT", False), ("unlisted-host.route-audit-sample.com", "OVERSEAS", False)])
        # Every label terminates in REJECT. Observe the full decision with the
        # actual Geo databases, without sending application traffic outside.
        labels = {"PROXY": "OVERSEAS", "DIRECT": "DOMESTIC"}
        rules = [",".join(labels.get(p, p) for p in r.split(",")) for r in build.mihomo_rules(cfg, marker_domain=marker_host)]
        groups = [{"name": n, "type": "select", "proxies": ["REJECT"]} for n in labels.values()]
        with tempfile.TemporaryDirectory() as td:
            for name in ("geosite.dat", "geoip.dat"):
                shutil.copyfile(DATA / name, Path(td) / name)
            with self.run_loopback_core(td, rules=rules, **{"geodata-mode": True, "proxy-groups": groups}) as (port, log):
                for domain, target, extra in cases:
                    with self.service_case(extra, tcp=domain, expected=target), self.open_socks(port) as conn:
                        name = domain.encode()
                        self.send_socks_connect(conn, bytes([3, len(name)]) + name, 443)
                        conn.sendall(b"test")
                        self.wait_for_route(log, b"--> " + name + b":443 ", b"using " + target.encode())
                for ip, family, atyp in [("192.168.1.1", socket.AF_INET, 1), ("223.5.5.5", socket.AF_INET, 1),
                                         ("2400:3200::1", socket.AF_INET6, 4)]:
                    with self.subTest(ip=ip), self.open_socks(port) as conn:
                        self.send_socks_connect(conn, bytes([atyp]) + socket.inet_pton(family, ip), 443)
                        conn.sendall(b"test")
                        self.wait_for_route(log, ip.encode(), b"using DOMESTIC")
                for host, dst, target in [
                    ("chatgpt.livekit.cloud", 3478, "OVERSEAS"), ("api.openai.com", 3478, "OVERSEAS"),
                    ("steamcommunity.com", 27015, "OVERSEAS"), ("www.bilibili.com", 443, "DOMESTIC"),
                    ("192.168.1.3", 53317, "DOMESTIC"), ("224.0.0.167", 53317, "DOMESTIC"),
                    ("unlisted-host.route-audit-sample.com", 3478, "OVERSEAS"),
                    ("unlisted-host.route-audit-sample.com", 443, "REJECT"),
                    ("2606:4700:4700::1111", 3478, "REJECT"), ("2400:3200::1", 3478, "DOMESTIC"),
                ]:
                    if ":" in host:
                        address = bytes([4]) + socket.inet_pton(socket.AF_INET6, host)
                    elif host[0].isdigit():
                        address = bytes([1]) + socket.inet_aton(host)
                    else:
                        address = bytes([3, len(host)]) + host.encode()
                    with self.service_case(True, udp=host, dst=dst, expected=target), \
                            self.open_socks(port) as conn, bind(True) as sender:
                        self.send_socks_udp(conn, sender, dst, b"local-udp-test", address)
                        self.wait_for_route(log, b"[UDP]", host.encode(), f":{dst} ".encode(),
                                            b"using " + target.encode())

    @unittest.skipUnless(HAS_GEODATA, "Needs local Geo data")
    def test_daily_service_dns_uses_expected_upstream(self):
        for verge in (False, True):
            with self.subTest(verge=verge):
                self.check_service_dns(verge)

    def check_service_dns(self, verge):
        dns = generate([{"proxies": [HOST]}], verge=verge)[0]["dns"]
        # Distinct local response codes identify the chosen resolver. TXT avoids
        # Fake-IP synthesis, so a policy misclassification is visible.
        markers = {tuple(build.CN_DOH): "success", tuple(build.REMOTE_DOH): "name_error"}
        for key, servers in dns["nameserver-policy"].items():
            dns["nameserver-policy"][key] = ["rcode://" + markers.get(tuple(servers), "format_error")]
        for key in ("nameserver", "proxy-server-nameserver", "direct-nameserver"):
            dns[key] = ["rcode://" + markers[tuple(dns[key])]]
        with tempfile.TemporaryDirectory() as td, bind(True) as client:
            shutil.copyfile(DATA / "geosite.dat", Path(td) / "geosite.dat")
            with bind(True) as holder:
                addr = holder.getsockname()
            dns.update({"listen": f"{addr[0]}:{addr[1]}", "default-nameserver": ["127.0.0.1"]})
            with self.run_loopback_core(td, dns=dns, rules=["MATCH,REJECT"], **{"geodata-mode": True}):
                cases = [(host, 0 if domestic else 3, extra) for host, domestic, extra in service_cases()]
                cases.append(("unlisted-host.route-audit-sample.com", 3, False))
                for index, (domain, code, extra) in enumerate(cases, 1):
                    with self.service_case(extra, dns=domain, verge=verge, expected=code):
                        name = b"".join(bytes([len(label)]) + label.encode() for label in domain.split("."))
                        client.sendto(struct.pack("!6H", index, 256, 1, 0, 0, 0) + name + b"\0\0\x10\0\x01", addr)
                        reply = client.recv(2048)
                        self.assertEqual(int.from_bytes(reply[:2], "big"), index)
                        self.assertEqual(reply[3] & 15, code)

    @unittest.skipUnless(HAS_GEODATA, "Needs local Geo data")
    def test_dns_reject_beats_private_ai_and_nested_direct(self):
        cfg = {"reject_domains": ["openai.com", "router.lan", "blocked.example"],
               "direct_domains": ["sub.blocked.example", "cdn.test"], "proxy_domains": ["foreign.cdn.test"]}
        dns = generate([{"proxies": [HOST]}])[0]["dns"]
        # Keep the generated order and substitute local RCODE responses for
        # external resolvers. The blocked policy itself remains unchanged.
        policy = build.dns_policies(cfg)
        other = ["rcode://name_error"]
        policy = {k: v if v == ["rcode://success"] else other for k, v in policy.items()}
        with tempfile.TemporaryDirectory() as td, bind(True) as client:
            shutil.copyfile(DATA / "geosite.dat", Path(td) / "geosite.dat")
            with bind(True) as holder:
                addr = holder.getsockname()
            dns.update({"listen": f"{addr[0]}:{addr[1]}", "nameserver-policy": policy,
                        "fake-ip-filter": build.get_fake_ip_filter(cfg), "nameserver": other,
                        "default-nameserver": ["127.0.0.1"], "proxy-server-nameserver": other,
                        "direct-nameserver": other})
            with self.run_loopback_core(td, dns=dns, rules=["MATCH,REJECT"], **{"geodata-mode": True}):
                for domain, qtype, rcode, answers in [
                    ("openai.com", 1, 0, 0), ("openai.com", 16, 0, 0), ("router.lan", 16, 0, 0),
                    ("sub.blocked.example", 16, 0, 0), ("chatgpt.com", 16, 3, 0),
                    ("foreign.cdn.test", 1, 0, 1), ("local.cdn.test", 1, 3, 0),
                    ("stun.example.com", 1, 3, 0),
                ]:
                    with self.subTest(domain=domain, qtype=qtype):
                        qname = b"".join(bytes([len(label)]) + label.encode() for label in domain.split("."))
                        query = struct.pack("!6H", 1, 256, 1, 0, 0, 0) + qname + b"\0" + struct.pack("!2H", qtype, 1)
                        client.sendto(query, addr)
                        response = client.recv(2048)
                        header = struct.unpack("!6H", response[:12])
                        self.assertEqual((header[1] & 15, header[3]), (rcode, answers))
                        if answers:
                            self.assertEqual(response[-4:-2], bytes([198, 18]))

    @unittest.skipUnless(HAS_GEODATA, "Needs local Geo data")
    def test_remote_dns_failure_never_retries_domestic_or_system(self):
        dns = generate([{"proxies": [HOST]}])[0]["dns"]
        self.assertNotIn("fallback", dns)
        self.assertEqual(dns["proxy-server-nameserver"], build.CN_DOH)
        with tempfile.TemporaryDirectory() as td, bind(True) as client, bind(True) as sentinel:
            shutil.copyfile(DATA / "geosite.dat", Path(td) / "geosite.dat")
            with bind(True) as holder:
                addr = holder.getsockname()
            domestic = [f"udp://127.0.0.1:{sentinel.getsockname()[1]}"]
            for key, values in dns["nameserver-policy"].items():
                self.assertIn(values, [build.REMOTE_DOH, build.CN_DOH, ["system"], ["rcode://success"]])
                if values == build.REMOTE_DOH:
                    dns["nameserver-policy"][key] = ["rcode://refused"]
                elif values != ["rcode://success"]:
                    dns["nameserver-policy"][key] = domestic
            dns.update({"listen": f"127.0.0.1:{addr[1]}", "default-nameserver": ["127.0.0.1"],
                        "nameserver": ["rcode://refused"], "proxy-server-nameserver": domestic,
                        "direct-nameserver": domestic})
            with self.run_loopback_core(td, dns=dns, rules=["MATCH,REJECT"], **{"geodata-mode": True}):
                for host in ("api.openai.com", "github.com", "unknown.route-audit-sample.com"):
                    name = b"".join(bytes([len(label)]) + label.encode() for label in host.split("."))
                    client.sendto(struct.pack("!6H", 1, 256, 1, 0, 0, 0) + name + b"\0\0\x10\0\x01", addr)
                    self.assertEqual(client.recv(2048)[3] & 15, 5, host)
                sentinel.settimeout(.35)
                with self.assertRaises(socket.timeout):
                    sentinel.recv(2048)

    def test_geoip_matches_literal_without_resolving_unknown_domain(self):
        generated, = generate([{"proxies": [HOST]}])
        geo_rule = next(rule for rule in generated["rules"] if rule.startswith("GEOIP,CN,"))
        # Label the GeoIP match distinctly and reject both paths so the test
        # observes the route decision independently of the host's dialer.
        self.assertEqual(geo_rule.split(",")[2], "DIRECT")
        tagged = geo_rule.replace(",DIRECT", ",LITERAL-CN", 1)
        group = {"name": "LITERAL-CN", "type": "select", "proxies": ["REJECT"]}
        with tempfile.TemporaryDirectory() as td, bind(True) as dns:
            # Protobuf GeoIPList with one CN entry containing only 127.0.0.1/32.
            (Path(td) / "geoip.dat").write_bytes(bytes.fromhex("0a0e0a02434e12080a047f0000011020"))
            dns_addr = f"udp://127.0.0.1:{dns.getsockname()[1]}"
            with self.run_loopback_core(td, rules=[tagged, "MATCH,REJECT"],
                                        dns={"enable": True, "nameserver": [dns_addr]},
                                        **{"geodata-mode": True, "proxy-groups": [group]}) as (port, log_path):
                with self.open_socks(port) as conn:
                    self.send_socks_connect(conn, bytes([1]) + socket.inet_aton("127.0.0.1"), 80)
                    conn.sendall(b"test")
                    self.wait_for_route(log_path, b"GeoIP(cn)", b"using LITERAL-CN")
                with self.open_socks(port) as conn:
                    domain = b"unknown.example.invalid"
                    self.send_socks_connect(conn, bytes([3, len(domain)]) + domain, 80)
                    conn.sendall(b"test")
                    # Any unexpected lookup is contained by this loopback socket.
                    dns.settimeout(0.4)
                    with self.assertRaises(socket.timeout):
                        dns.recv(512)
                    self.wait_for_route(log_path, domain, b"match Match using REJECT")
