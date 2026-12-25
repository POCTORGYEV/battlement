"""Tests for dependency & repo hygiene checks."""
import unittest

from battlement.checks import run_checks


def _findings(text: str, path: str) -> list:
    return [f for f in run_checks(path, text) if f.rule_id.startswith("SG-HYG")]


class RequirementsTests(unittest.TestCase):
    def test_unpinned_dependency(self):
        findings = _findings("flask\nrequests==2.31.0\n", "requirements.txt")
        self.assertTrue(any(f.rule_id == "SG-HYG-001" and "flask" in f.title for f in findings))

    def test_pinned_dependency_ok(self):
        findings = _findings("flask==3.0.0\n", "requirements.txt")
        self.assertFalse(any(f.rule_id == "SG-HYG-001" for f in findings))


class DebugTests(unittest.TestCase):
    def test_debug_true_flagged(self):
        findings = _findings('DEBUG = True\n', "settings.py")
        self.assertTrue(any(f.rule_id == "SG-HYG-002" for f in findings))

    def test_debug_false_ok(self):
        findings = _findings("DEBUG = False\n", "settings.py")
        self.assertFalse(any(f.rule_id == "SG-HYG-002" for f in findings))


class InternalIpTests(unittest.TestCase):
    def test_internal_ip_flagged(self):
        findings = _findings('url = "http://192.168.1.50/api"\n', "app.py")
        self.assertTrue(any(f.rule_id == "SG-HYG-003" for f in findings))

    def test_public_ip_ok(self):
        findings = _findings('url = "http://93.184.216.34/api"\n', "app.py")
        self.assertFalse(any(f.rule_id == "SG-HYG-003" for f in findings))


class SecurityTodoTests(unittest.TestCase):
    def test_security_todo_flagged(self):
        text = "# TODO: bypass auth check before release\n"
        findings = _findings(text, "app.py")
        self.assertTrue(any(f.rule_id == "SG-HYG-004" for f in findings))


if __name__ == "__main__":
    unittest.main()
