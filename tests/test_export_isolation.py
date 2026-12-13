"""Offline regression tests for evidence boundaries."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "TOOLS"))
import sarif_export


class ExportIsolation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.logs = self.root / "case"
        self.logs.mkdir()
        self.source = self.logs / "findings.jsonl"
        self.exporter = object.__new__(sarif_export.SarifExporter)

    def test_shared_reports_and_unscoped_logs_are_excluded(self):
        reports = self.root / "reports"
        reports.mkdir()
        (reports / "senoria_findings.json").write_text(
            json.dumps({"findings": [{"kind": "old"}]}), encoding="utf-8")
        (self.logs / "old_session.log").write_text("[🔥 HACK] stale", encoding="utf-8")
        with patch.object(sarif_export, "_root", str(self.root)):
            with self.assertRaises(FileNotFoundError):
                self.exporter._collect_findings(self.logs)
            self.source.touch()
            self.assertEqual([], self.exporter._collect_findings(self.logs))
            self.source.write_text('{"title":"current"}\n' * 2, encoding="utf-8")
            rows = self.exporter._collect_findings(self.logs)
            self.assertEqual(["current"], [row["title"] for row in rows])

    def test_invalid_inputs_do_not_pass_as_clean(self):
        for bad in ("{", "[]"):
            self.source.write_text("{}\n" + bad, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "line 2"):
                self.exporter._collect_findings(self.logs)
        with self.assertRaises(FileNotFoundError):
            self.exporter._collect_findings(self.root / "missing")
