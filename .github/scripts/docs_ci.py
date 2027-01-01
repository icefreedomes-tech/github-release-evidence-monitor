"""Conservative scope detection and lightweight README validation for GitHub CI."""
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

SHA = re.compile(r"[0-9a-f]{40}")
README_CHANGE = re.compile(
    rb":100644 100644 [0-9a-f]{40} [0-9a-f]{40} M\x00README\.md\x00"
)
LINK = re.compile(r"\]\(([^\s)]+)\)")
SECRET_MARKERS = (
    re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b"),
    re.compile(r"\b(?:sk-[A-Za-z0-9_-]{30,}|AKIA[A-Z0-9]{16})\b"),
)


def git(root, *args):
    return subprocess.run(
        ["git", "-C", str(root), *args],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30
    ).stdout


def scope(root, name, ref, sha, event):
    """Anything except one plain README edit requires the full matrix."""
    if not isinstance(event, dict) or not all(isinstance(value, str) for value in (name, ref, sha)):
        return "full"
    if not SHA.fullmatch(sha):
        return "full"
    try:
        if name == "push" and ref.startswith("refs/heads/"):
            if event.get("ref") != ref or event.get("after") != sha:
                return "full"
            base = event.get("before", "")
        elif name == "pull_request" and re.fullmatch(r"refs/pull/\d+/merge", ref):
            base = event["pull_request"]["base"]["sha"]
        else:
            return "full"
        if not isinstance(base, str) or not SHA.fullmatch(base) or base == sha:
            return "full"
        if git(root, "rev-parse", "HEAD").strip().decode("ascii") != sha:
            return "full"
        git(root, "merge-base", "--is-ancestor", base, sha)
        changes = git(root, "diff", "--raw", "--no-abbrev", "--no-renames", "-z", base, sha, "--")
        return "docs" if README_CHANGE.fullmatch(changes) else "full"
    except (OSError, ValueError, UnicodeError, KeyError, TypeError, subprocess.SubprocessError):
        return "full"


def validate_readme(root):
    path = root / "README.md"
    if not path.is_file() or path.is_symlink() or path.resolve() != path:
        raise ValueError("README.md must be an ordinary file")
    raw = path.read_bytes()
    text = raw.decode("utf-8")
    if not text.strip() or raw.startswith(b"\xef\xbb\xbf") or not raw.endswith(b"\n"):
        raise ValueError("README.md must be nonempty UTF-8 with a final newline")
    if b"\r" in raw or any(ord(char) < 32 and char not in "\n\t" for char in text):
        raise ValueError("README.md contains invalid control characters or line endings")
    if any(pattern.search(text) for pattern in SECRET_MARKERS):
        raise ValueError("README.md contains a suspected secret")
    if sum(line.lstrip().startswith("```") for line in text.splitlines()) % 2:
        raise ValueError("README.md has an unclosed fenced code block")
    for match in LINK.finditer(text):
        url = urlsplit(match.group(1))
        if url.scheme:
            if url.scheme != "https" or not url.netloc or url.username or url.password:
                raise ValueError("README.md has an invalid external link")
        elif url.netloc or url.path.startswith("/"):
            raise ValueError("README.md links must be HTTPS or repository-relative")
        elif url.path:
            target = (root / unquote(url.path)).resolve()
            if not target.is_relative_to(root) or not target.exists():
                raise ValueError("README.md has a missing or out-of-tree relative link")


def main():
    root = Path(__file__).resolve().parents[2]
    if len(sys.argv) == 2 and sys.argv[1] == "validate":
        validate_readme(root)
        print("README validation passed")
        return
    if len(sys.argv) != 2 or sys.argv[1] != "classify":
        raise SystemExit("usage: docs_ci.py classify|validate")
    try:
        event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
        mode = scope(root, os.environ["GITHUB_EVENT_NAME"], os.environ["GITHUB_REF"],
                     os.environ["GITHUB_SHA"], event)
    except (OSError, ValueError, KeyError, TypeError):
        mode = "full"
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        print(f"mode={mode}", file=output)
    print(f"CI scope: {mode}")


if __name__ == "__main__":
    main()
