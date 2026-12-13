"""Regression tests for source-only benchmarks."""
import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("source_benchmark", ROOT / "TOOLS" / "benchmark.py")
benchmark = importlib.util.module_from_spec(spec)
spec.loader.exec_module(benchmark)


class BenchmarkTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.tools = self.root / "TOOLS"
        self.tools.mkdir()

    def test_compilation_does_not_execute_source(self):
        (self.tools / "example.py").write_text("raise RuntimeError('must not run')\n", encoding="utf-8")
        row = benchmark.benchmark(self.root, repeats=2)["files"][0]
        self.assertEqual(row["status"], "syntax_pass")
        self.assertEqual(row["samples"], 2)
        self.assertGreaterEqual(row["compile_p95_ms"], 0)

    def test_syntax_error_is_reported(self):
        (self.tools / "bad.py").write_text("def broken(\n", encoding="utf-8")
        self.assertEqual(benchmark.benchmark(self.root)["summary"], {"syntax_fail": 1})

    def test_non_python_inventory_only(self):
        (self.tools / "example.go").write_text("package main\n", encoding="utf-8")
        row = benchmark.benchmark(self.root)["files"][0]
        self.assertEqual(row["status"], "inventory_only")
        self.assertNotIn("compile_median_ms", row)

    def test_compare_inventory(self):
        (self.tools / "shared.py").write_text("pass\n", encoding="utf-8")
        other = self.root / "reference"
        (other / "TOOLS").mkdir(parents=True)
        (other / "TOOLS" / "shared.py").write_text("pass\n", encoding="utf-8")
        (other / "TOOLS" / "additional.py").write_text("pass\n", encoding="utf-8")
        report = benchmark.benchmark(self.root, compare_root=other)
        self.assertEqual(report["inventory_comparison"]["shared_count"], 1)
        self.assertEqual(report["inventory_comparison"]["reference_only_count"], 1)

    def test_json_only_and_exit_code(self):
        (self.tools / "bad.py").write_text("def broken(\n", encoding="utf-8")
        out = io.StringIO()
        with patch.object(benchmark, "benchmark", wraps=lambda **kwargs: self.original(**kwargs)):
            with contextlib.redirect_stdout(out):
                code = benchmark.main(["--code", "--repeats", "1"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out.getvalue())["summary"]["syntax_fail"], 1)

    def original(self, **kwargs):
        return self.saved_benchmark(self.root, **kwargs)

    saved_benchmark = staticmethod(benchmark.benchmark)

    def test_empty_inventory_is_not_success(self):
        with self.assertRaisesRegex(ValueError, "No supported"):
            benchmark.benchmark(self.root)

    def test_linked_tools_root_is_rejected(self):
        real = self.root / "real"
        self.tools.rename(real)
        (real / "fixture.py").write_text("pass")
        try:
            self.tools.symlink_to(real, target_is_directory=True)
        except OSError as error:
            self.skipTest(str(error))
        with self.assertRaisesRegex(ValueError, "real directory"):
            benchmark.inventory(self.root)

    def test_nested_links_are_excluded(self):
        (self.tools / "keep.py").write_text("pass")
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "excluded.py").write_text("pass")
        try:
            (self.tools / "nested").symlink_to(outside, target_is_directory=True)
            (self.tools / "linked.py").symlink_to(outside / "excluded.py")
        except OSError as error:
            self.skipTest(str(error))
        self.assertEqual(list(benchmark.inventory(self.root)), ["keep.py"])

    def test_compiler_recursion_error_is_reported(self):
        path = self.tools / "nested.py"
        path.write_text("pass")
        with patch("builtins.compile", side_effect=RecursionError):
            row = benchmark.inspect_source(path.name, path, 1)
        self.assertEqual(row["status"], "read_or_compile_error")

    def test_percentile_boundary(self):
        self.assertEqual(benchmark.percentile(list(range(1, 21)), .95), 19)
        self.assertEqual(benchmark.percentile([0.125], .95), .125)

    def test_invalid_repeat_count(self):
        with self.assertRaises(ValueError):
            benchmark.benchmark(self.root, repeats=51)


if __name__ == "__main__":
    unittest.main()
