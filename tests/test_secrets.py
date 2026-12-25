"""Tests for the secrets check module."""
import unittest

from battlement.checks import run_checks


class SecretsTests(unittest.TestCase):
    def _scan(self, text: str, path: str = "app.py") -> list:
        return [f for f in run_checks(path, text) if f.rule_id.startswith("SG-SEC")]

    def test_aws_access_key(self):
        findings = self._scan('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"')
        self.assertTrue(any(f.rule_id == "SG-SEC-001" for f in findings))
        # evidence must be masked, not the full key
        hit = next(f for f in findings if f.rule_id == "SG-SEC-001")
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", hit.evidence)

    def test_github_token(self):
        text = "token: ghp_" + "a" * 36
        findings = self._scan(text, path=".env")
        self.assertTrue(any(f.rule_id == "SG-SEC-002" for f in findings))

    def test_private_key_block(self):
        text = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
        findings = self._scan(text, path="id_rsa")
        self.assertTrue(any(f.rule_id == "SG-SEC-006" for f in findings))

    def test_openai_key(self):
        text = 'OPENAI_API_KEY = "sk-' + "a1B2c3D4e5F6g7H8i9J0" + '"'
        findings = self._scan(text)
        self.assertTrue(any(f.rule_id == "SG-SEC-003" for f in findings))

    def test_clean_code_has_no_secrets(self):
        text = 'def add(a, b):\n    return a + b\n'
        self.assertEqual(self._scan(text), [])


if __name__ == "__main__":
    unittest.main()
