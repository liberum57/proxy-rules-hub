"""Validate the commit going to main without writing to the working tree."""
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile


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
        subprocess.run([*python, "-m", "unittest", "discover", "-s", "tests"], cwd=root, check=True,
                       env={**os.environ, "REQUIRE_MIHOMO_TESTS": "1"})


if __name__ == "__main__":
    check(sys.argv[1])
