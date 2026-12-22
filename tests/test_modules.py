"""Exercise real module files with local fixtures only. Never run code from a remote module."""
import contextlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from unittest import TestCase, mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import module_audit as ma


def module(name):
    return (ROOT / "modules" / name).read_text("utf8")


class ModuleTests(TestCase):
    def test_daily_modules(self):
        base, sdk = ma.check_local()
        self.assertEqual((len(base), len(sdk)), (26, 15))
        self.assertIn("ads-img-qc.xhscdn.com", base)
        self.assertIn("mi.gdt.qq.com", sdk)
        workflow = (ROOT / ".github/workflows/build.yml").read_text("utf8")
        self.assertIn('cron: "17 2 * * *"', workflow)
        self.assertIn("scripts/module_audit.py --online", workflow.split("  module-health:\n")[1])

    def test_reject_injected_rules_and_metadata(self):
        for name in ma.APPROVED:
            text = module(name)
            for change in ("\n[Script]\nx = type=http-response,script-path=https://example.invalid/x.js",
                           "\n[General]\ndns-server = system", "\n[MITM]\nhostname = *",
                           "\n[Rule]\nFINAL,DIRECT", "\n#!raw-url=https://example.invalid/other"):
                with self.subTest(name=name, change=change), self.assertRaises(ValueError):
                    ma.directives(name, text + change)
        for name, old, new in [
            (ma.BASE, "adse.ximalaya.com", "dns.jd.com"),
            (ma.SDK, "mi.gdt.qq.com", "qq.com"),
            (ma.EXTRA, "DOMAIN,edith.xiaohongshu.com", "DOMAIN-SUFFIX,xiaohongshu.com"),
            (ma.EXTRA, "%APPEND%", "%APPEND% api.m.jd.com,"),
            (ma.EXTRA, "status-code=200", "status-code=301"),
        ]:
            with self.subTest(name=name, old=old), self.assertRaises(ValueError):
                ma.directives(name, module(name).replace(old, new))

    def test_targeted_paths_only(self):
        lines = ma.directives(ma.EXTRA, module(ma.EXTRA))
        patterns = [re.compile(s.split()[1 if s.startswith("http-response-jq ") else 0])
                    for s in lines if s.startswith(("http-response-jq ", "^"))]
        self.assertEqual(len(patterns), 4)
        for i, paths in enumerate((
            ["app.bilibili.com/x/v2/splash/" + p for p in ("show", "list", "event/list2")],
            [h + "/api/sns/v10/system_service/" + p for h in ma.HOSTS[1:3] for p in ("config", "splash_config")],
            ["bootrealtime.uve.weibo.com/v1/ad/realtime"],
            ["bootpreload.uve.weibo.com/v3/ad/preload"],
        )):
            for path in paths:
                for suffix in ("", "?os=ios&v=4"):
                    url = "https://" + path + suffix
                    self.assertEqual([k for k, p in enumerate(patterns) if p.match(url)], [i], url)
                for wrong in (path + "Extra", path + "/details", "other." + path):
                    self.assertFalse(any(p.match("https://" + wrong) for p in patterns), wrong)
        for path in ("app.bilibili.com/x/v2/feed/index", "edith.xiaohongshu.com/api/sns/v2/note/feed",
                     "edith.rnote.com/api/sns/v1/user/config", "bootrealtime.uve.weibo.com/v1/ad/preload",
                     "api.m.jd.com/client.action?functionId=start", "interface.music.163.com/api/ad"):
            self.assertFalse(any(p.match("https://" + path) for p in patterns), path)

    def test_jq_rewrites_and_passthrough(self):
        jq = shutil.which("jq")
        if not jq and not os.getenv("GITHUB_ACTIONS"):
            self.skipTest("Install jq to run response fixtures locally")
        self.assertIsNotNone(jq, "The CI runner must include jq")
        rules = ma.directives(ma.EXTRA, module(ma.EXTRA))
        filters = [x.split(" '", 1)[1][:-1] for x in rules if x.startswith("http-response-jq ")]
        self.assertEqual(len(filters), 2)
        cases = [
            ({"list": [1], "event_list": [2], "show": [3], "keep": 4},
             {"list": [], "event_list": [], "show": [], "keep": 4}),
            ({"loading_img": "ad", "splash": {}, "ads_groups": [1], "settings": {"k": 1}},
             {"ads_groups": [], "settings": {"k": 1}}),
        ]
        for expr, (before, after) in zip(filters, cases):
            neutral = [None, False, 12, "text", [], {}, {"data": None}, {"data": "other"},
                       {"data": {"list": 1, "ads_groups": "other", "keep": True}}]
            inputs = [*neutral, {"data": before, "code": 0}]
            proc = subprocess.run([jq, "-c", expr], input="\n".join(map(json.dumps, inputs)),
                                  text=True, capture_output=True, timeout=10)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual([json.loads(s) for s in proc.stdout.splitlines()],
                             [*neutral, {"data": after, "code": 0}])

    def test_reference_drift_and_bad_downloads(self):
        items = [f"ad{i}.invalid" for i in range(120)]
        refs = {"awavenue": "\n".join("||" + h + "^" for h in items),
                "anti-ad": "\n".join(items),
                "fmz200": "\n".join(f"DOMAIN,{h},REJECT" for h in items)}
        self.assertFalse(ma.reference_changes(refs, {items[0]}, {items[1]}))
        self.assertEqual(len(ma.reference_changes(refs, {"lost.invalid"}, {"lost.invalid"})), 3)
        with self.assertRaises(ValueError):
            ma.reference_changes({"osuphi": "unrecognized"}, set(), set())
        with self.assertRaises(ValueError):
            ma.reference_changes({"anti-ad": ""}, set(), set())
        sample = "[Body Rewrite]\n[Map Local]\n[MITM]\n"
        self.assertTrue(ma.reference_changes({"osuphi": sample}, set(), set()))

    @mock.patch.dict(os.environ, GITHUB_EVENT_NAME="schedule", GITHUB_STEP_SUMMARY="")
    @mock.patch("health.previous_warnings", return_value=set())
    def test_schedule_verifies_published_files_and_retries(self, previous):
        def fetch(url):
            if url.startswith(ma.PUBLIC):
                return module(url.split("/")[-1]), None
            raise TimeoutError()

        with mock.patch("audit.fetch_text", side_effect=fetch) as download, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(ma.online(), 0)
            self.assertEqual(download.call_count, 7)
            previous.assert_called_with("module-health")
            previous.return_value = {"offline-osuphi"}
            self.assertEqual(ma.online(), 1)
            previous.return_value = set()
            download.side_effect = lambda u: ("mismatch", None) if u.startswith(ma.PUBLIC) else fetch(u)
            self.assertEqual(ma.online(), 1)
