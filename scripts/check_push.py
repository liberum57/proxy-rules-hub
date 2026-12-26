"""Validate the commit going to main without writing to the working tree."""
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

from ci_assets import UNAVAILABLE


def check(oid):
    archive = subprocess.check_output(["git", "archive", "--format=zip", oid])
    with tempfile.TemporaryDirectory() as tmp, zipfile.ZipFile(io.BytesIO(archive)) as snapshot:
        snapshot.extractall(tmp)
        root = Path(tmp)
        python = [sys.executable, "-B"]
        subprocess.run([*python, "-W", "error", "scripts/build.py"], cwd=root, check=True)
        for file in (root / "dist").rglob("*"):
            if file.is_file():
                name = file.relative_to(root).as_posix()
                if name not in snapshot.namelist() or file.read_bytes() != snapshot.read(name):
                    sys.exit(f"Stale or missing {name}. Rebuild and commit dist/ before pushing.")
        subprocess.run(["node", "--check", "dist/clash-verge/Script.js"], cwd=root, check=True)
        env = {**os.environ, "REQUIRE_MIHOMO_TESTS": "1"}
        # A CDN outage must not block a push. A missing or malformed list must.
        lists = root / "shadowrocket-data"
        code = subprocess.run([*python, "scripts/ci_assets.py", "--shadowrocket", str(lists)], cwd=root).returncode
        if code == 0:
            env.update({"SHADOWROCKET_DATA": str(lists), "REQUIRE_SHADOWROCKET_TESTS": "1"})
        elif code != UNAVAILABLE:
            sys.exit("A Shadowrocket rule list is missing or malformed. Check SHADOWROCKET_RULES_URLS.")
        subprocess.run([*python, "-m", "unittest", "discover", "-s", "tests"], cwd=root, check=True, env=env)


if __name__ == "__main__":
    check(sys.argv[1])
