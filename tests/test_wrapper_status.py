"""Offline process status checks with disposable fixture scripts."""
import contextlib
import io
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "TOOLS"))
import run_lmx


class WrapperStatus(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.wrapper = Path(tmp.name) / "run_lmx.py"
        shutil.copyfile(run_lmx.__file__, self.wrapper)

    def invoke(self, *args):
        return subprocess.run([sys.executable, str(self.wrapper), *args],
                              capture_output=True, text=True, timeout=10)

    def test_usage(self):
        result = self.invoke("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("usage:", result.stdout)
        self.assertEqual(self.invoke().returncode, 2)
        self.assertEqual(self.invoke("missing.py").returncode, 2)

    def test_child_status_and_streams(self):
        for code in (0, 7):
            self.wrapper.with_name("fixture.py").write_text(
                f"import sys\nprint('out')\nprint('err', file=sys.stderr)\nsys.exit({code})\n",
                encoding="utf-8")
            result = self.invoke("fixture.py")
            self.assertEqual(result.returncode, code)
            self.assertEqual(result.stdout.strip(), "out")
            self.assertEqual(result.stderr.strip(), "err")

    def test_launch_errors(self):
        for error, code in [(OSError("fixture"), 1),
                            (subprocess.TimeoutExpired("fixture", 600), 124)]:
            with patch.object(subprocess, "run", side_effect=error), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(run_lmx.run_agent("run_lmx.py"), code)
