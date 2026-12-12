"""Validate the generated fragments with synthetic outbounds and no active tunnels."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"


def load(path):
    return json.loads((DIST / path).read_text("utf8"))


class OtherCoreTests(unittest.TestCase):
    def check(self, doc, command, env=None):
        with tempfile.TemporaryDirectory() as td:
            Path(td, "check.json").write_text(json.dumps(doc), "utf8")
            result = subprocess.run(command, cwd=td, env=env, capture_output=True, timeout=30,
                                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            self.assertEqual(result.returncode, 0, (result.stdout + result.stderr).decode("utf8", "replace"))

    @unittest.skipUnless(os.environ.get("SING_BOX_BIN"), "Set SING_BOX_BIN for native sing-box validation")
    def test_sing_box(self):
        doc = load("sing-box/route.json")
        doc["outbounds"] = [
            {"type": "socks", "server": "127.0.0.1", "server_port": 9, "tag": "proxy"},
            {"type": "direct", "tag": "direct"},
        ]
        self.check(doc, [os.environ["SING_BOX_BIN"], "check", "-c", "check.json"])

    @unittest.skipUnless(os.environ.get("XRAY_BIN") and os.environ.get("MIHOMO_DATA"),
                         "Set XRAY_BIN and MIHOMO_DATA for native Xray validation")
    def test_xray(self):
        rules = [{k: v for k, v in r.items() if k not in ("enabled", "remarks")}
                 for r in load("v2rayn/routing.json") if r["enabled"]]
        doc = {
            "dns": load("v2rayn/dns-xray.json"),
            "routing": {"domainStrategy": "AsIs", "rules": rules},
            "outbounds": [{"tag": name, "protocol": "blackhole"} for name in ("proxy", "direct", "block")],
        }
        env = dict(os.environ, XRAY_LOCATION_ASSET=os.environ["MIHOMO_DATA"])
        self.check(doc, [os.environ["XRAY_BIN"], "run", "-test", "-config", "check.json"], env)
