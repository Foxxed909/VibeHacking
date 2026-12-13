#!/usr/bin/env python3
"""
sarif_export.py — Enterprise SARIF 2.1.0, JUnit XML & JSON Findings Exporter.

Aggregates VibeHacking findings from logs/findings.jsonl into:
  - SARIF 2.1.0 (reports/vibe.sarif) for GitHub Advanced Security / Code Scanning
  - JUnit XML (reports/vibe-junit.xml) for GitLab CI / Jenkins / Azure DevOps
  - JSON Summary (reports/findings_summary.json) for SIEM / DefectDojo ingestion

Supports `--fail-on {critical,high,medium,low}` to act as a CI/CD pipeline gate.
"""
import argparse
import datetime
import glob
import json
import os
import re
import sys
import tempfile
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from privacy_guard import sanitize_text, sanitize_data
from vibe_core import FRAMEWORK_VERSION, VibeTool

_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SEVERITY_RANK = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


class SarifExporter(VibeTool):
    def __init__(self):
        super().__init__("SARIF Exporter", "Enterprise SARIF 2.1.0 & JUnit XML Compliance Exporter")

    def _collect_findings(self, log_dir):
        findings = []
        seen = set()

        # Never assign old text logs to the current session target.
        jsonl_path = os.path.join(log_dir, "findings.jsonl")
        if not os.path.isdir(log_dir):
            raise FileNotFoundError(log_dir)
        shared = os.path.realpath(log_dir) == os.path.realpath(os.path.join(_root, "logs"))
        if not shared or os.path.exists(jsonl_path):
            with open(jsonl_path, encoding="utf-8") as fh:
                for number, line in enumerate(fh, 1):
                    if not line.strip():
                        continue
                    try:
                        item = json.loads(line)
                    except json.JSONDecodeError as exc:
                        raise ValueError(f"Invalid findings.jsonl line {number}") from exc
                    if not isinstance(item, dict):
                        if shared:
                            continue  # Legacy streams may contain JSON placeholders.
                        raise ValueError(f"Expected object on findings.jsonl line {number}")
                    item = sanitize_data(item)
                    if str(item.get("tool", "")).lower() == "sarif exporter":
                        continue
                    key = tuple(str(item.get(k, "")) for k in ("tool", "title", "location"))
                    if key not in seen:
                        seen.add(key)
                        findings.append(item)

        # Custom log directories must never inherit repository-wide reports.
        if not shared:
            return findings

        # Secondary source: reports/senoria_findings.json
        senoria_json = os.path.join(_root, "reports", "senoria_findings.json")
        if os.path.isfile(senoria_json):
            try:
                with open(senoria_json, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
                    raise ValueError("Expected a findings list in the shared report")
                for f in data["findings"]:
                    if not isinstance(f, dict):
                        raise ValueError("Expected a finding object in the shared report")
                    title = f"Senoria: {f.get('kind', 'Secret')} at line {f.get('line', 1)}"
                    loc = str(f.get("url") or data.get("target") or "")
                    key = ("Senoria", title, loc)
                    if key not in seen:
                        seen.add(key)
                        findings.append({
                            "timestamp": data.get("generated_at", ""),
                            "tool": "Senoria",
                            "title": sanitize_text(title),
                            "severity": f.get("severity", "high"),
                            "location": sanitize_text(loc),
                            "evidence": sanitize_text(f.get("evidence", "")),
                            "recommendation": "Rotate the exposed credential immediately and remove it from public bundles.",
                            "cwe": "CWE-798",
                            "owasp": "A02:2021-Cryptographic Failures",
                        })
            except (OSError, json.JSONDecodeError) as exc:
                raise ValueError("Cannot read shared Senoria findings") from exc

        # Legacy shared logs have no reliable target association.
        if not findings and not os.path.exists(jsonl_path):
            session_target = "unknown"
            for log_file in sorted(glob.glob(os.path.join(log_dir, "*_session.log"))):
                base = os.path.basename(log_file)
                tool_stem = base.replace("_session.log", "")
                if tool_stem in ("lmx", "sarif_exporter", "sarif exporter"):
                    continue
                try:
                    with open(log_file, "r", encoding="utf-8", errors="replace") as fh:
                        for line in fh:
                            m = re.search(r"\[(🔴 CRITICAL|🔥 HACK)\]\s*(.+)$", line.strip())
                            if not m:
                                continue
                            tag, msg = m.group(1), m.group(2).strip()
                            sev = "critical" if "CRITICAL" in tag else "high"
                            title = f"{tool_stem.upper()}: {msg[:100]}"
                            key = (tool_stem, title, session_target)
                            if key not in seen:
                                seen.add(key)
                                findings.append({
                                    "timestamp": "",
                                    "tool": tool_stem,
                                    "title": sanitize_text(title),
                                    "severity": sev,
                                    "location": sanitize_text(session_target),
                                    "evidence": sanitize_text(msg),
                                    "recommendation": "Review the affected endpoint and apply defense-in-depth controls.",
                                    "cwe": "unclassified",
                                    "owasp": "unclassified",
                                })
                except OSError as exc:
                    raise ValueError('Cannot read legacy log') from exc

        return findings

    @staticmethod
    def _rule_id(finding):
        tool_slug = re.sub(r"[^A-Za-z0-9]+", "-", str(finding.get("tool", "vibe"))).strip("-").upper()
        cwe = str((finding.get("cwe") or "unclassified")).upper()
        return f"VIBE-{tool_slug}-{cwe}"

    def build_sarif(self, findings):
        rules_map = {}
        results = []

        for f in findings:
            rule_id = self._rule_id(f)
            sev = str(f.get("severity", "medium")).lower()
            cwe = str((f.get("cwe") or "unclassified"))
            owasp = str((f.get("owasp") or "unclassified"))

            if rule_id not in rules_map:
                rules_map[rule_id] = {
                    "id": rule_id,
                    "name": f"{f.get('tool', 'VibeHacking')}SecurityCheck",
                    "shortDescription": {"text": f"{f.get('tool', 'VibeTool')} Security Audit ({cwe})"},
                    "fullDescription": {
                        "text": f"Automated black-box security check by {f.get('tool', 'VibeTool')} mapped to {cwe} / {owasp}."
                    },
                    "properties": {
                        "tags": ["security", "black-box"] + [tag for tag in (cwe, owasp) if tag != "unclassified"],
                    },
                }

            loc_uri = f.get("location")
            results.append({
                "ruleId": rule_id,
                "level": SARIF_LEVEL.get(sev, "warning"),
                "message": {
                    "text": f"[{sev.upper()}] {f.get('title', '')} — Evidence: {f.get('evidence', '')}"
                },
                "properties": {
                    "severity": sev,
                    "tool": f.get("tool", ""),
                    "cwe": cwe,
                    "owasp": owasp,
                    "recommendation": f.get("recommendation", ""),
                },
            })
            if loc_uri and loc_uri != "unknown":
                results[-1]["locations"] = [
                    {"physicalLocation": {"artifactLocation": {"uri": str(loc_uri)}}}
                ]

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "VibeHacking",
                            "version": FRAMEWORK_VERSION,
                            "informationUri": "https://github.com/Foxxed909/VibeHacking",
                            "rules": list(rules_map.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }

    @staticmethod
    def write_junit_xml(findings, junit_path):
        suites = ET.Element("testsuites", name="VibeHacking Security Audit", tests=str(max(1, len(findings))))
        suite = ET.SubElement(
            suites,
            "testsuite",
            name="VibeHacking",
            tests=str(max(1, len(findings))),
            failures=str(len(findings)),
        )

        if not findings:
            ET.SubElement(suite, "testcase", classname="VibeHacking.Baseline", name="NoSecurityFindings")
        else:
            for f in findings:
                tc = ET.SubElement(
                    suite,
                    "testcase",
                    classname=f"VibeHacking.{f.get('tool', 'Tool')}",
                    name=f"[{f.get('severity', 'medium').upper()}] {f.get('title', 'Finding')[:120]}",
                )
                fail = ET.SubElement(
                    tc,
                    "failure",
                    type=f"{(f.get('cwe') or 'unclassified')} ({(f.get('owasp') or 'unclassified')})",
                    message=str(f.get("title", "")),
                )
                fail.text = (
                    f"Severity: {f.get('severity', '').upper()}\n"
                    f"Tool: {f.get('tool', '')}\n"
                    f"Location: {f.get('location', '')}\n"
                    f"CWE: {f.get('cwe', '')} | OWASP: {f.get('owasp', '')}\n"
                    f"Evidence: {f.get('evidence', '')}\n"
                    f"Recommendation: {f.get('recommendation', '')}"
                )

        # XML 1.0 disallows control characters often found in console evidence.
        invalid = re.compile(r"[^\x09\x0a\x0d\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")
        for node in suites.iter():
            for name, value in node.attrib.items():
                node.set(name, invalid.sub("\ufffd", value))
            if node.text:
                node.text = invalid.sub("\ufffd", node.text)
        tree = ET.ElementTree(suites)
        os.makedirs(os.path.dirname(os.path.abspath(junit_path)), exist_ok=True)
        tree.write(junit_path, encoding="utf-8", xml_declaration=True)

    def _write_reports(self, findings, counts, sarif_path, junit_path, summary_path):
        summary_doc = {
            "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "version": FRAMEWORK_VERSION,
            "total_findings": len(findings),
            "counts_by_severity": counts,
            "findings": findings,
        }
        # Stage all formats before replacing any previous output.
        staged = {}
        try:
            for path in (sarif_path, summary_path, junit_path):
                folder = os.path.dirname(os.path.abspath(path))
                os.makedirs(folder, exist_ok=True)
                with tempfile.NamedTemporaryFile(dir=folder, delete=False) as fh:
                    staged[path] = fh.name
            for path, doc in ((sarif_path, self.build_sarif(findings)), (summary_path, summary_doc)):
                with open(staged[path], "w", encoding="utf-8") as fh:
                    json.dump(doc, fh, indent=2, allow_nan=False)
            self.write_junit_xml(findings, staged[junit_path])
            for path, temp in staged.items():
                os.replace(temp, path)
        finally:
            for temp in staged.values():
                try:
                    os.unlink(temp)
                except FileNotFoundError:
                    pass

    def run(self, log_dir=None, sarif_out=None, junit_out=None, json_out=None, fail_on="none"):
        self.banner()
        log_dir = log_dir or self.log_dir
        reports_dir = os.path.join(_root, "reports")

        sarif_path = sarif_out or os.path.join(reports_dir, "vibe.sarif")
        junit_path = junit_out or os.path.join(reports_dir, "vibe-junit.xml")
        summary_path = json_out or os.path.join(reports_dir, "findings_summary.json")

        try:
            paths = [os.path.normcase(os.path.realpath(p)) for p in
                     (sarif_path, junit_path, summary_path, os.path.join(log_dir, "findings.jsonl"),
                      os.path.join(reports_dir, "senoria_findings.json"))]
            if len(set(paths)) != len(paths) or any(os.path.isdir(p) for p in paths[:3]):
                raise ValueError("Report outputs must be distinct from each other and input files")
            findings = self._collect_findings(log_dir)
            counts = dict.fromkeys(SEVERITY_RANK, 0)
            for row in findings:
                severity = str(row.get("severity", "medium")).strip().lower()
                if severity not in counts:
                    raise ValueError("Unrecognized finding severity")
                row["severity"] = severity
                row["title"] = str(row.get("title") or "Finding")
                counts[severity] += 1
            self._write_reports(findings, counts, sarif_path, junit_path, summary_path)
        except (OSError, ValueError) as exc:
            self.log(f"Cannot export report: {exc}", "fail")
            return 2

        self.log(f"Compiled {len(findings)} structured finding(s): {counts}", "info")
        self.log(f"SARIF 2.1.0 report : {sarif_path}", "pass")
        self.log(f"JUnit XML report   : {junit_path}", "pass")
        self.log(f"JSON summary report: {summary_path}", "pass")

        if fail_on and fail_on != "none":
            threshold = SEVERITY_RANK.get(fail_on.lower(), 99)
            breaches = sum(counts[key] for key, rank in SEVERITY_RANK.items() if rank >= threshold)
            if breaches:
                self.log(
                    f"CI/CD Gate FAILED: {breaches} finding(s) at or above '{fail_on.upper()}' severity.",
                    "fail",
                )
                return 1
            self.log(f"CI/CD Gate PASSED: 0 findings at or above '{fail_on.upper()}'.", "pass")

        return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="SARIF Exporter - Generate SARIF 2.1.0, JUnit XML, and JSON security reports for CI/CD"
    )
    parser.add_argument("--log-dir", default=None, help="Directory for findings.jsonl. Use a fresh directory per assessment. Default logs/ also includes shared Senoria reports.")
    parser.add_argument("--sarif-out", default=None, help="Output path for SARIF 2.1.0 file (default: reports/vibe.sarif)")
    parser.add_argument("--junit-out", default=None, help="Output path for JUnit XML file (default: reports/vibe-junit.xml)")
    parser.add_argument("--json-out", default=None, help="Output path for JSON summary (default: reports/findings_summary.json)")
    parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "none"],
        default="none",
        help="Exit non-zero (1) if any finding meets or exceeds this severity",
    )
    parser.add_argument("-v", "--version", action="version", version="SARIF Exporter 1.0.0")
    args = parser.parse_args()

    sys.exit(
        SarifExporter().run(
            log_dir=args.log_dir,
            sarif_out=args.sarif_out,
            junit_out=args.junit_out,
            json_out=args.json_out,
            fail_on=args.fail_on,
        )
    )
