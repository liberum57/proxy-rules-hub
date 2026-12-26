"""Scan staged blobs locally and every pushed commit in CI. Never print matches."""
import argparse
import re
import subprocess
import sys

RULES = {
    "access token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[A-Z0-9]{16}|sk-[\w-]{25,})\b"),
    "private key": re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    "node URL": re.compile(r"\b(?:ssr?|vmess|vless|trojan|hysteria2?|hy2|tuic|anytls|wireguard)://[^\s<>]+", re.I),
    "authenticated URL": re.compile(r"https?://[^\s/<>]+:[^\s/<>]+@", re.I),
    "subscription": re.compile(r"https?://[^\s<>]+(?:[?&](?:token|key|auth|api[_-]?key|access_token)=|/(?:sub|subscribe|subscription)/)[^\s<>]+", re.I),
    "UUID": re.compile(r"(?i)\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b"),
    "credential field": re.compile(r"""(?im)^\s*["']?(?:password|passwd|private-key|client-secret|auth-token)["']?\s*:\s*["']?[a-z0-9+/=_-]{6,}"""),
}
EMAIL = re.compile(r"(?i)(?<![\w.+-])[\w.+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,}\b")
NOREPLY = re.compile(r"(?i)[a-z0-9_+\[\]-]+@users\.noreply\.github\.com")
# Public address in the co-author trailer. It is not accepted as a commit identity.
TRAILER = "noreply@anthropic.com"
ASSET = re.compile(r"(?:apple|microsoft|steam|category-games)@cn\.(?:list|srs)")


def findings(text):
    issues = {label for label, pattern in RULES.items() if pattern.search(text)}
    for address in EMAIL.findall(text):
        if not (NOREPLY.fullmatch(address) or ASSET.fullmatch(address) or address.lower() == TRAILER):
            issues.add("personal email")
    return issues


def git(*args):
    return subprocess.check_output(["git", *args])


def scan(staged=False, base=None, head="HEAD"):
    errors = set()
    seen = set()
    if staged:
        refs = [git("write-tree").decode().strip()]
        for role in ("GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"):
            if not NOREPLY.fullmatch(git("var", role).decode().split("<")[-1].split(">")[0]):
                errors.add("Set the GitHub noreply commit identity")
    else:
        target = head
        if base and re.fullmatch(r"[a-f0-9]{40}", base) and base != "0" * 40:
            if subprocess.run(["git", "cat-file", "-e", base], stderr=subprocess.DEVNULL).returncode == 0:
                target = f"{base}..{head}"
        refs = git("rev-list", target).decode().splitlines() or [head]
    for ref in refs:
        if not staged:
            author, committer, message = git("show", "-s", "--format=%ae%n%ce%n%B", ref).decode("utf8").split("\n", 2)
            if not all(NOREPLY.fullmatch(email) for email in (author, committer)):
                errors.add(f"{ref[:8]}: use GitHub noreply identities")
            errors.update(f"{ref[:8]} message: {kind}" for kind in findings(message))
        for entry in git("ls-tree", "-rz", ref).split(b"\0"):
            if not entry:
                continue
            meta, filename = entry.split(b"\t", 1)
            mode, kind, blob = meta.decode().split()
            if kind != "blob" or mode == "120000":
                errors.add("No submodules or symlinks in this public rules repo")
                continue
            if findings(filename.decode("utf8", "replace")):
                errors.add("Sensitive-looking file name")
            if blob in seen:
                continue
            seen.add(blob)
            try:
                data = git("cat-file", "blob", blob).decode("utf8")
                if "\0" in data:
                    raise ValueError("binary")
            except ValueError:
                errors.add(f"blob {blob[:10]}: text files only")
                continue
            errors.update(f"blob {blob[:10]}: {label}" for label in findings(data))
    return errors


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--staged", action="store_true")
    parser.add_argument("--base")
    parser.add_argument("--head", default="HEAD")
    matches = scan(**vars(parser.parse_args()))
    if matches:
        print("\n".join(sorted(matches)), file=sys.stderr)
        sys.exit(1)
    print("Public content and commit identity checks passed.")
