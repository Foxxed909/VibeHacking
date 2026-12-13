"""Offline regression tests for evidence boundaries."""
import xml.etree.ElementTree as ET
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

    def export(self, row, **kwargs):
        self.source.write_text(json.dumps(row) + "\n", encoding="utf-8")
        with patch.object(sarif_export, "_root", str(self.root)), \
                patch.object(self.exporter, "log"), patch.object(self.exporter, "banner"):
            return self.exporter.run(log_dir=self.logs, **kwargs)

    def test_default_severity_and_unattributed_evidence(self):
        self.assertEqual(self.export({"title": "a\x00b", "evidence": "\x1b"}, fail_on="medium"), 1)
        reports = self.root / "reports"
        summary = json.loads((reports / "findings_summary.json").read_text())
        self.assertEqual(summary["counts_by_severity"]["medium"], 1)
        result = json.loads((reports / "vibe.sarif").read_text())["runs"][0]["results"][0]
        self.assertEqual(result["level"], "warning")
        self.assertNotIn("locations", result)
        self.assertEqual(len(ET.parse(reports / "vibe-junit.xml").findall(".//failure")), 1)

    def test_gate_and_invalid_severity(self):
        self.assertEqual(self.export({"severity": " Low "}, fail_on="high"), 0)
        self.assertEqual(self.export({"severity": "other"}, fail_on="high"), 2)

    def test_outputs_cannot_overwrite_source_or_each_other(self):
        self.assertEqual(self.export({}, json_out=self.source), 2)
        self.assertEqual(self.source.read_text(), "{}\n")
        path = self.root / "duplicate"
        self.assertEqual(self.export({}, json_out=path, sarif_out=path), 2)
        self.assertFalse(path.exists())

    def test_failed_staging_preserves_existing_reports(self):
        previous = self.root / "old.json"
        previous.write_text("previous")
        with patch.object(self.exporter, "write_junit_xml", side_effect=OSError("fixture")):
            self.assertEqual(self.export({}, json_out=previous), 2)
        self.assertEqual(previous.read_text(), "previous")
        self.assertEqual(list((self.root / "reports").iterdir()), [])
