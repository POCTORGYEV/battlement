"""Tests for report rendering and CLI exit codes."""
import json
import os
import tempfile
import unittest

from battlement import cli
from battlement.findings import Finding, grade
from battlement.report import render_json, render_sarif


def _finding(**kw) -> Finding:
    base = dict(rule_id="SG-TEST", title="Test rule", severity="high", path="a.py")
    base.update(kw)
    return Finding(**base)


class RenderTests(unittest.TestCase):
    def test_sarif_structure(self):
        payload = json.loads(render_sarif([_finding(line=3, column=5)]))
        self.assertEqual(payload["version"], "2.1.0")
        run = payload["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "battlement")
        self.assertTrue(any(r["id"] == "SG-TEST" for r in run["tool"]["driver"]["rules"]))
        result = run["results"][0]
        region = result["locations"][0]["physicalLocation"]["region"]
        self.assertEqual(region["startLine"], 3)

    def test_json_report(self):
        payload = json.loads(render_json([_finding()], files_scanned=1, root="/tmp"))
        self.assertEqual(payload["findings_total"], 1)
        self.assertGreaterEqual(payload["risk_score"], 12)

    def test_grade_scale(self):
        self.assertEqual(grade(0), "A+")
        self.assertIn(grade(500), {"D", "F"})


class CliTests(unittest.TestCase):
    def _run(self, *argv: str) -> int:
        return cli.main(list(argv))

    def test_clean_dir_exits_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "clean.py")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("def ok():\n    return 42\n")
            self.assertEqual(self._run(tmp, "--quiet"), 0)

    def test_findings_gate_exit_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "leak.py")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write('KEY = "AKIAIOSFODNN7EXAMPLE"\n')
            self.assertEqual(self._run(tmp, "--quiet"), 1)

    def test_missing_path_exits_two(self):
        self.assertEqual(self._run("/nonexistent/path/xyz", "--quiet"), 2)


if __name__ == "__main__":
    unittest.main()
