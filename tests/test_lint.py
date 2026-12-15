import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
LINT = REPO_ROOT / "scripts" / "lint.sh"


class LintCommandTest(unittest.TestCase):
    """Observable behaviour of scripts/lint.sh: exit code and messages."""

    def test_missing_tools_fail_with_clear_message(self):
        with tempfile.TemporaryDirectory() as temp:
            for tool in ("bash", "find", "sort", "dirname"):
                os.symlink(shutil.which(tool), Path(temp) / tool)
            result = subprocess.run(
                [shutil.which("bash"), str(LINT)],
                capture_output=True, text=True, timeout=30,
                env={"PATH": temp},
            )
        self.assertEqual(result.returncode, 1)
        self.assertIn("Missing required tools", result.stderr)
        self.assertIn("shellcheck", result.stderr)
        self.assertIn("shfmt", result.stderr)
        self.assertIn("Install with", result.stderr)

    @unittest.skipUnless(
        shutil.which("shellcheck") and shutil.which("shfmt"),
        "shellcheck and shfmt required",
    )
    def test_clean_repo_passes(self):
        result = subprocess.run(
            ["bash", str(LINT)], capture_output=True, text=True, timeout=300,
        )
        self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
        self.assertIn("OK: all checks passed", result.stdout)


if __name__ == "__main__":
    unittest.main()
