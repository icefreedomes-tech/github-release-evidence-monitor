"""CI resource policy must not turn a timeout into detected mutation."""
import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "mutation_check", Path(__file__).resolve().parents[2] / "tests" / "mutation_check.py"
)
MUTATION = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MUTATION)


class MutationPolicyTests(unittest.TestCase):
    def test_platform_limits(self):
        for cpus in (None, 1, 2, 4, 16):
            with self.subTest(cpus=cpus):
                self.assertEqual(MUTATION.mutation_limits("nt", cpus), (min(cpus or 2, 2), 120))
                self.assertEqual(MUTATION.mutation_limits("posix", cpus), (min(cpus or 2, 4), 60))

    def test_all_mutations_retained(self):
        self.assertEqual(len(MUTATION.mutants) + len(MUTATION.additional), 28)

    def test_timeout_remains_invalid_and_assertion_failure_counts(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in ("README.md", "LICENSE", "watchlist.json", "start-monitor.ps1"):
                (root / name).write_text("fixture", encoding="utf-8")
            for name in ("release_monitor", "tests", "web", "scripts"):
                (root / name).mkdir()
            (root / "release_monitor" / "domain.py").write_text("original", encoding="utf-8")
            spec = ("fixture", "domain.py", "original", "changed")
            with patch.object(MUTATION, "root", root), patch.object(
                MUTATION, "mutation_limits", return_value=(2, 120)
            ):
                with patch.object(MUTATION.subprocess, "run",
                                  side_effect=subprocess.TimeoutExpired("fixture", 120)) as run:
                    _, detected, _, detail = MUTATION._run_mutant(spec)
                    self.assertFalse(detected)
                    self.assertIn("TIMEOUT after 120s", detail)
                    self.assertEqual(run.call_args.kwargs["timeout"], 120)
                for returncode, output, expected in (
                    (1, "FAIL: fixture\nFAILED (failures=1)\n", True),
                    (1, "FAIL: fixture\nFAILED (failures=1, errors=1)\n", False),
                    (0, "OK\n", False),
                ):
                    with self.subTest(output=output), patch.object(
                        MUTATION.subprocess, "run",
                        return_value=subprocess.CompletedProcess("fixture", returncode, "", output)
                    ):
                        _, detected, _, _ = MUTATION._run_mutant(spec)
                        self.assertEqual(detected, expected)


if __name__ == "__main__":
    unittest.main()
