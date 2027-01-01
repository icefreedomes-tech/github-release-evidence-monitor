"""Run the scope classifier against real, isolated Git histories."""
import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "docs_ci", Path(__file__).resolve().parents[1] / "scripts" / "docs_ci.py"
)
DOCS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DOCS)


class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.git("init", "-q")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "core.autocrlf", "false")
        (self.root / "README.md").write_bytes(b"# Original\n")
        (self.root / "code.py").write_bytes(b"pass\n")
        self.base = self.commit()

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-C", str(self.root), *args], stderr=subprocess.PIPE
        ).decode().strip()

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "Fixture")
        return self.git("rev-parse", "HEAD")

    def push(self, head, base=None, ref="refs/heads/main"):
        return DOCS.scope(
            self.root, "push", ref, head,
            {"ref": ref, "after": head, "before": self.base if base is None else base}
        )

    def readme_edit(self):
        (self.root / "README.md").write_bytes(b"# Changed\n")
        return self.commit()

    def test_only_readme_edit_is_docs(self):
        self.assertEqual(self.push(self.readme_edit()), "docs")

    def test_pr_readme_edit_is_docs(self):
        head = self.readme_edit()
        self.assertEqual(DOCS.scope(self.root, "pull_request", "refs/pull/1/merge",
                                    head, {"pull_request": {"base": {"sha": self.base}}}), "docs")

    def test_code_and_readme_edit_is_full(self):
        (self.root / "code.py").write_bytes(b"print(1)\n")
        self.assertEqual(self.push(self.readme_edit()), "full")

    def test_readme_delete_or_new_file_is_full(self):
        (self.root / "README.md").unlink()
        self.assertEqual(self.push(self.commit()), "full")

    def test_unknown_base_empty_diff_and_tag_are_full(self):
        head = self.readme_edit()
        self.assertEqual(self.push(head, "0" * 40), "full")
        self.assertEqual(self.push(head, head), "full")
        self.assertEqual(self.push(head, ref="refs/tags/v1.0"), "full")
        self.assertEqual(DOCS.scope(self.root, "workflow_dispatch", "refs/heads/main", head, {}), "full")

    def test_non_ancestor_is_full(self):
        head = self.readme_edit()
        self.git("checkout", "--detach", self.base)
        (self.root / "README.md").write_bytes(b"# Other branch\n")
        other = self.commit()
        self.assertEqual(self.push(other, head), "full")

    def test_event_mismatch_is_full(self):
        head = self.readme_edit()
        self.assertEqual(DOCS.scope(self.root, "push", "refs/heads/main", head,
                                    {"ref": "refs/heads/main", "before": self.base, "after": self.base}), "full")
        self.assertEqual(DOCS.scope(self.root, "push", "refs/heads/main", head, {}), "full")

    def test_malformed_event_is_full(self):
        head = self.readme_edit()
        for event in (None, [], {"pull_request": None}):
            with self.subTest(event=event):
                self.assertEqual(DOCS.scope(self.root, "pull_request", "refs/pull/1/merge", head, event), "full")

    def test_readme_mode_change_is_full(self):
        self.git("update-index", "--chmod=+x", "README.md")
        self.git("commit", "-qm", "Mode change")
        self.assertEqual(self.push(self.git("rev-parse", "HEAD")), "full")

    def test_workflow_file_always_requires_full(self):
        workflow = self.root / ".github" / "workflows" / "ci.yml"
        workflow.parent.mkdir(parents=True)
        workflow.write_bytes(b"name: CI\n")
        self.assertEqual(self.push(self.commit()), "full")


class ValidationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def validate(self, content):
        (self.root / "README.md").write_bytes(content)
        DOCS.validate_readme(self.root)

    def test_valid(self):
        (self.root / "LICENSE").write_bytes(b"Fixture\n")
        self.validate(b"# README\n[project](https://github.com/account/repo)\n[license](LICENSE)\n")

    def test_invalid_fails(self):
        for content in (b"", b"bad", b"\xff\n", b"a\r\n", b"```\n",
                        b"[missing](missing.txt)\n", b"[bad](http://example.invalid)\n",
                        b"[outside](../README.md)\n", b"-----BEGIN PRIVATE KEY-----\n",
                        b"ghp_" + b"x" * 36 + b"\n"):
            with self.subTest(content=content), self.assertRaises((ValueError, UnicodeError)):
                self.validate(content)


if __name__ == "__main__":
    unittest.main()
