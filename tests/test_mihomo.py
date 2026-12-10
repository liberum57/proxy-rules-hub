"""Optional real-core tests. Use only synthetic nodes, local geodata and loopback."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
import unittest

from test_privacy import BLOCKED, HOST, NODE, ROOT, generate

CORE = os.environ.get("MIHOMO_BIN") or shutil.which("mihomo")
DATA = Path(os.environ.get("MIHOMO_DATA", Path(os.environ.get("APPDATA", "")) /
                           "io.github.clash-verge-rev.clash-verge-rev"))
if not CORE and os.name == "nt":
    installed = Path("D:/Apps/Clash Verge/verge-mihomo.exe")
    if installed.is_file():
        CORE = str(installed)
HAS_GEODATA = all((DATA / name).is_file() for name in ("geosite.dat", "geoip.dat"))
if os.environ.get("REQUIRE_MIHOMO_TESTS") == "1" and not (CORE and NODE and HAS_GEODATA):
    raise RuntimeError("Native Mihomo tests require the core, Node and both Geo data files")
FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)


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

            fixtures = [{"proxies": [HOST]}, {"proxies": [HOST, BLOCKED]},
                        {"proxies": [BLOCKED]}, {"proxies": [], "rules": ["MATCH,DIRECT"]},
                        {"proxy-providers": {"local": {"type": "inline", "payload": [BLOCKED]}}}]
            for out in generate(fixtures):
                out["geo-auto-update"] = False
                out["geox-url"] = {key: "http://127.0.0.1:9/" + key for key in out["geox-url"]}
                # -t validates the full TUN block without activating it.
                check(json.dumps(out, ensure_ascii=False))
            yaml = (ROOT / "dist/mihomo" / "override.yaml").read_text("utf8")
            yaml = yaml.replace("geo-auto-update: true", "geo-auto-update: false")
            yaml = yaml.replace("https://cdn.jsdelivr.net/", "http://127.0.0.1:9/")
            check(yaml + "proxies: " + json.dumps([dict(HOST, name="PROXY")]) + "\n")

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
        path = Path(directory) / "loopback.yaml"
        path.write_text(json.dumps(cfg), "utf8")
        proc = subprocess.Popen([CORE, "-d", directory, "-f", str(path)], cwd=directory,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=FLAGS)
        logs = []
        try:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and proc.poll() is None:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                        break
                except OSError:
                    time.sleep(0.04)
            else:
                self.fail("Isolated core did not start")
            yield port, logs
        finally:
            if proc.poll() is None:
                proc.terminate()
            logs.append(proc.communicate(timeout=5)[0])

    @contextmanager
    def open_socks(self, port):
        with socket.create_connection(("127.0.0.1", port), timeout=2) as conn:
            conn.sendall(bytes([5, 1, 0]))
            self.assertEqual(conn.recv(2), bytes([5, 0]))
            yield conn

    def send_socks_udp(self, conn, sender, target_port, payload):
        conn.sendall(bytes([5, 3, 0, 1]) + bytes(6))
        reply = conn.recv(32)
        self.assertEqual(reply[:4], bytes([5, 0, 0, 1]))
        udp_port = int.from_bytes(reply[8:10], "big")
        packet = bytes([0, 0, 0, 1]) + socket.inet_aton("127.0.0.1")
        packet += target_port.to_bytes(2, "big") + payload
        sender.sendto(packet, ("127.0.0.1", udp_port))

    def send_socks_connect(self, conn, address, target_port):
        conn.sendall(bytes([5, 1, 0]) + address + target_port.to_bytes(2, "big"))

    def test_unsupported_udp_fails_closed(self):
        generated, = generate([{"proxies": [HOST]}])
        tail = generated["rules"][-2:]
        # Isolate the tail since daily routing explicitly allows local addresses.
        for rules, delivered in [(tail[:1], True), (tail, False)]:
            with tempfile.TemporaryDirectory() as td, bind(True) as dest, bind(True) as sender:
                with self.run_loopback_core(td, rules=rules, proxies=[HOST],
                                            **{"proxy-groups": [generated["proxy-groups"][0]]}) as (port, logs):
                    with self.open_socks(port) as conn:
                        payload = b"local-guard-test"
                        self.send_socks_udp(conn, sender, dest.getsockname()[1], payload)
                        if delivered:
                            self.assertEqual(dest.recv(1024), payload)
                        else:
                            with self.assertRaises(socket.timeout):
                                dest.recv(1024)
                self.assertIn(b"using DIRECT" if delivered else b"using REJECT", logs[0])

    def test_853_rejects_tcp_and_udp_before_direct(self):
        generated, = generate([{"proxies": [HOST]}])
        # Deliberately put a local direct rule after the generated first rule.
        rules = [generated["rules"][0], "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", "MATCH,REJECT"]
        with tempfile.TemporaryDirectory() as td, bind(True) as sender:
            with self.run_loopback_core(td, rules=rules) as (port, logs):
                with self.open_socks(port) as conn:
                    self.send_socks_connect(conn, bytes([1]) + socket.inet_aton("127.0.0.1"), 853)
                    # Mihomo sends SOCKS success before deciding the route and then closes on REJECT.
                    with conn.makefile("rb") as reply:
                        self.assertEqual(reply.read(10)[:2], bytes([5, 0]))
                        self.assertEqual(reply.read(1), b"")
                with self.open_socks(port) as conn:
                    self.send_socks_udp(conn, sender, 853, b"local-dns-port-test")
                    # The relay handles UDP asynchronously.
                    time.sleep(0.4)
        for protocol in (b"[TCP]", b"[UDP]"):
            self.assertTrue(any(protocol in line and b"DstPort(853)" in line and b"using REJECT" in line
                                for line in logs[0].splitlines()), logs[0])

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
                                        **{"geodata-mode": True, "proxy-groups": [group]}) as (port, logs):
                with self.open_socks(port) as conn:
                    self.send_socks_connect(conn, bytes([1]) + socket.inet_aton("127.0.0.1"), 80)
                    with conn.makefile("rb") as reply:
                        self.assertEqual(reply.read(10)[:2], bytes([5, 0]))
                        self.assertEqual(reply.read(1), b"")
                with self.open_socks(port) as conn:
                    domain = b"unknown.example.invalid"
                    self.send_socks_connect(conn, bytes([3, len(domain)]) + domain, 80)
                    # Any unexpected lookup is contained by this loopback socket.
                    dns.settimeout(0.4)
                    with self.assertRaises(socket.timeout):
                        dns.recv(512)
            self.assertIn(b"GeoIP(cn) using LITERAL-CN", logs[0])
            self.assertIn(b"unknown.example.invalid", logs[0])
            self.assertIn(b"match Match using REJECT", logs[0])
