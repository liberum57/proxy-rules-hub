"""Run the standalone workflow body offline, replacing only GitHub CLI and sleep."""
import datetime as dt
import json
from pathlib import Path
import subprocess
import textwrap
import unittest
from unittest.mock import patch


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/schedule-watch.yml"
BASE = "repos/liberum57/proxy-rules-hub/actions/workflows/"
DAILY = BASE + "build.yml"
WATCH = BASE + "schedule-watch.yml"


class ScheduleWatchTests(unittest.TestCase):
    def setUp(self):
        self.yaml = WORKFLOW.read_text("utf8")
        self.states = {WATCH: "active", DAILY: "active"}
        self.writes = []
        self.age = 24
        self.errors = 0
        self.ignore_enable = False
        self.dispatch_timeout = False

    def gh(self, args, **kwargs):
        self.assertEqual(args[:3], ["gh", "api", "--method"])
        method, path = args[3:5]
        if self.errors:
            self.errors -= 1
            raise subprocess.CalledProcessError(1, args)
        if method == "GET":
            if path.startswith(DAILY + "/runs?"):
                self.assertIn("event=schedule", path)
                self.assertIn("branch=main", path)
                self.assertIn("status=success", path)
                stamp = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=self.age or 0)
                runs = [] if self.age is None else [{"created_at": stamp.isoformat()}]
                return json.dumps({"workflow_runs": runs})
            return json.dumps({"state": self.states[path]})
        self.writes.append((method, path))
        if method == "PUT":
            self.assertTrue(path.endswith("/enable"))
            if not self.ignore_enable:
                self.states[path[:-7]] = "active"
        else:
            self.assertEqual(args[5:], ["-f", "ref=main"])
            if self.dispatch_timeout:
                raise subprocess.TimeoutExpired(args, 25)
        return ""

    def run_watch(self):
        body = textwrap.dedent(self.yaml.split("run: |\n", 1)[1])
        with patch("subprocess.check_output", side_effect=self.gh), patch("time.sleep"), patch("builtins.print"):
            exec(compile(body, str(WORKFLOW), "exec"), {"__name__": "__main__"})

    def test_isolated_schedule_and_manual_run_only(self):
        self.assertIn("actions: write", self.yaml)
        self.assertIn("github.ref == 'refs/heads/main'", self.yaml)
        self.assertIn("github.repository == 'liberum57/proxy-rules-hub'", self.yaml)
        self.assertIn("cron:", self.yaml)
        self.assertIn("workflow_dispatch:", self.yaml)
        for key in ("uses:", "contents:", "issues:", "pull_request", "push:", "secrets."):
            self.assertNotIn(key, self.yaml)

    def test_healthy_and_transient_api_failure(self):
        self.errors = 1
        self.run_watch()
        self.assertEqual(self.writes, [("PUT", WATCH + "/enable"), ("PUT", DAILY + "/enable")])

    def test_respect_manual_pause(self):
        self.states[DAILY] = "disabled_manually"
        self.run_watch()
        self.assertEqual(self.writes, [("PUT", WATCH + "/enable")])

    def test_inactivity_recovers_once(self):
        self.states[DAILY] = "disabled_inactivity"
        self.run_watch()
        self.assertEqual(self.writes, [("PUT", WATCH + "/enable"), ("PUT", DAILY + "/enable"),
                                       ("POST", DAILY + "/dispatches")])

    def test_stale_or_missing_schedule_and_unknown_state_fail(self):
        for age in (80, None):
            self.age = age
            with self.assertRaisesRegex(SystemExit, "72"):
                self.run_watch()
        self.states[DAILY] = "disabled_fork"
        self.writes.clear()
        with self.assertRaises(SystemExit):
            self.run_watch()
        self.assertEqual(self.writes, [("PUT", WATCH + "/enable")])

    def test_repeated_api_failure_stops(self):
        self.errors = 3
        with self.assertRaises(SystemExit):
            self.run_watch()
        self.assertEqual(self.writes, [])

    def test_failed_activation_never_dispatches(self):
        self.states[DAILY] = "disabled_inactivity"
        self.ignore_enable = True
        with self.assertRaisesRegex(SystemExit, "verify activation"):
            self.run_watch()
        self.assertFalse(any(method == "POST" for method, path in self.writes))

    def test_ambiguous_dispatch_is_not_repeated(self):
        self.states[DAILY] = "disabled_inactivity"
        self.dispatch_timeout = True
        with self.assertRaisesRegex(SystemExit, "POST"):
            self.run_watch()
        self.assertEqual(self.writes.count(("POST", DAILY + "/dispatches")), 1)
