"""Tests for infrastructure & CI configuration checks."""
import unittest

from battlement.checks import run_checks


def _findings(text: str, path: str) -> list:
    return [f for f in run_checks(path, text) if f.rule_id.startswith("SG-CFG")]


class ComposeTests(unittest.TestCase):
    def test_privileged_container(self):
        text = "services:\n  db:\n    image: postgres\n    privileged: true\n"
        findings = _findings(text, "docker-compose.yml")
        self.assertTrue(any(f.rule_id == "SG-CFG-001" for f in findings))

    def test_docker_socket(self):
        text = 'volumes:\n  - "/var/run/docker.sock:/var/run/docker.sock"\n'
        findings = _findings(text, "compose.yaml")
        self.assertTrue(any(f.rule_id == "SG-CFG-002" for f in findings))


class WorkflowTests(unittest.TestCase):
    def test_event_data_in_shell_is_flagged(self):
        text = (
            "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - name: greet\n"
            "        run: |\n"
            "          echo \"${{ github.event.issue.title }}\"\n"
        )
        findings = _findings(text, ".github/workflows/ci.yml")
        self.assertTrue(any(f.rule_id == "SG-CFG-006" for f in findings))

    def test_event_data_in_env_is_not_flagged(self):
        text = (
            "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - name: safe\n"
            "        env:\n"
            "          TITLE: ${{ github.event.issue.title }}\n"
            "        run: echo \"$TITLE\"\n"
        )
        findings = _findings(text, ".github/workflows/ci.yml")
        self.assertFalse(any(f.rule_id == "SG-CFG-006" for f in findings))

    def test_pull_request_target_with_head_ref(self):
        text = (
            "on: pull_request_target\njobs:\n  ci:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - uses: actions/checkout@v4\n"
            "        with:\n          ref: ${{ github.event.head_ref }}\n"
        )
        findings = _findings(text, ".github/workflows/ci.yml")
        self.assertTrue(any(f.rule_id == "SG-CFG-007" for f in findings))

    def test_unpinned_action(self):
        text = "jobs:\n  ci:\n    steps:\n      - uses: actions/checkout@v4\n"
        findings = _findings(text, ".github/workflows/ci.yml")
        self.assertTrue(any(f.rule_id == "SG-CFG-008" for f in findings))


class NginxTests(unittest.TestCase):
    def test_legacy_tls(self):
        text = "server {\n  ssl_protocols TLSv1 TLSv1.1;\n}\n"
        findings = _findings(text, "nginx.conf")
        self.assertTrue(any(f.rule_id == "SG-CFG-005" for f in findings))

    def test_modern_tls_ok(self):
        text = "server {\n  ssl_protocols TLSv1.2 TLSv1.3;\n}\n"
        findings = _findings(text, "nginx.conf")
        self.assertFalse(any(f.rule_id == "SG-CFG-005" for f in findings))


if __name__ == "__main__":
    unittest.main()
