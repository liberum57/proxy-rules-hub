"""Optional real-core tests. Use only synthetic nodes, local geodata and loopback."""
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

    def test_unsupported_udp_fails_closed(self):
        generated, = generate([{"proxies": [HOST]}])
        tail = generated["rules"][-2:]
        # Isolate the generated tail: the full daily profile intentionally allows local addresses.
        for rules, delivered in [(tail[:1], True), (tail, False)]:
            with tempfile.TemporaryDirectory() as td, bind(True) as dest, bind(True) as sender:
                with bind() as holder:
                    port = holder.getsockname()[1]
                cfg = {"socks-port": port, "bind-address": "127.0.0.1", "allow-lan": False,
                       "mode": "rule", "log-level": "debug", "ipv6": False, "tun": {"enable": False},
                       "dns": {"enable": False}, "proxies": [HOST], "rules": rules,
                       "proxy-groups": [generated["proxy-groups"][0]]}
                path = Path(td) / "loopback.yaml"
                path.write_text(json.dumps(cfg), "utf8")
                proc = subprocess.Popen([CORE, "-d", td, "-f", str(path)], cwd=td, stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, creationflags=FLAGS)
                try:
                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline and proc.poll() is None:
                        try:
                            conn = socket.create_connection(("127.0.0.1", port), timeout=0.25)
                            break
                        except OSError:
                            time.sleep(0.04)
                    else:
                        self.fail("Isolated core did not start")
                    with conn:
                        conn.settimeout(2)
                        conn.sendall(bytes([5, 1, 0]))
                        self.assertEqual(conn.recv(2), bytes([5, 0]))
                        conn.sendall(bytes([5, 3, 0, 1]) + bytes(6))
                        reply = conn.recv(32)
                        self.assertEqual(reply[:4], bytes([5, 0, 0, 1]))
                        udp_port = int.from_bytes(reply[8:10], "big")
                        payload = b"local-guard-test"
                        packet = bytes([0, 0, 0, 1]) + socket.inet_aton("127.0.0.1")
                        packet += dest.getsockname()[1].to_bytes(2, "big") + payload
                        sender.sendto(packet, ("127.0.0.1", udp_port))
                        if delivered:
                            self.assertEqual(dest.recv(1024), payload)
                        else:
                            with self.assertRaises(socket.timeout):
                                dest.recv(1024)
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                    logs = proc.communicate(timeout=5)[0]
                self.assertIn(b"using DIRECT" if delivered else b"using REJECT", logs)
