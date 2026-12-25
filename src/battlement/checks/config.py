"""Infrastructure & CI configuration checks (SG-CFG-*).

Covers Docker Compose, Kubernetes manifests, nginx and GitHub Actions
workflows — the places where small teams most often ship an unsafe default.
"""
from __future__ import annotations

import re
from typing import List

from ..findings import Finding
from . import Check, register


def _is_compose(path: str) -> bool:
    name = path.rsplit("/", 1)[-1].lower()
    return name in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}


def _is_k8s_yaml(path: str) -> bool:
    if not (path.endswith(".yml") or path.endswith(".yaml")):
        return False
    # Heuristic: k8s manifests declare a kind/apiVersion pair.
    return True  # content-level checks below are specific enough


def _is_nginx(path: str) -> bool:
    name = path.rsplit("/", 1)[-1].lower()
    return "nginx" in path.lower() or name.endswith(".conf") and "nginx" in name


def _is_workflow(path: str) -> bool:
    parts = path.split("/")
    return ".github" in parts and "workflows" in parts


# ---------------------------------------------------------------- compose

_PRIVILEGED = re.compile(r"^\s*privileged:\s*(true|yes)\b", re.IGNORECASE)
_DOCKER_SOCK = re.compile(r"/var/run/docker\.sock")


def _scan_compose(text: str, path: str) -> List[Finding]:
    out: List[Finding] = []
    for line_no, line in enumerate(text.splitlines(), 1):
        if _PRIVILEGED.search(line):
            out.append(Finding(
                rule_id="SG-CFG-001", title="Privileged container", severity="high",
                path=path, line=line_no, evidence=line.strip()[:80],
                message="A privileged container can escape most isolation boundaries.",
                remediation="Drop `privileged: true`; grant only the specific capabilities needed.",
            ))
        if _DOCKER_SOCK.search(line):
            out.append(Finding(
                rule_id="SG-CFG-002", title="Docker socket mounted", severity="medium",
                path=path, line=line_no, evidence="/var/run/docker.sock",
                message="Mounting the Docker socket is equivalent to root on the host.",
                remediation="Prefer a dedicated service API or tightly scoped socket proxy (e.g. twirp/Socket.Shim).",
            ))
    return out


# ------------------------------------------------------------------- k8s

_HOST_NS = re.compile(r"^\s*(hostPID|hostNetwork|hostIPC):\s*(true|yes)\b", re.IGNORECASE)
_PRIV_ESC = re.compile(r"^\s*allowPrivilegeEscalation:\s*(true|yes)\b", re.IGNORECASE)


def _scan_k8s(text: str, path: str) -> List[Finding]:
    if "kind:" not in text or "apiVersion:" not in text:
        return []  # not a k8s manifest despite the .yml extension
    out: List[Finding] = []
    for line_no, line in enumerate(text.splitlines(), 1):
        m = _HOST_NS.search(line)
        if m:
            out.append(Finding(
                rule_id="SG-CFG-003", title=f"Pod shares host {m.group(1)} namespace", severity="medium",
                path=path, line=line_no, evidence=line.strip()[:80],
                message="Sharing a host namespace weakens pod isolation and leaks host state.",
                remediation="Disable the shared namespace unless the workload strictly requires it.",
            ))
        if _PRIV_ESC.search(line):
            out.append(Finding(
                rule_id="SG-CFG-004", title="Privilege escalation allowed", severity="medium",
                path=path, line=line_no, evidence=line.strip()[:80],
                message="allowPrivilegeEscalation: true lets a process gain more privileges than its parent.",
                remediation="Set allowPrivilegeEscalation: false and drop the ALL capability where possible.",
            ))
    return out


# ------------------------------------------------------------------ nginx

_LEGACY_TLS = re.compile(r"ssl_protocols\s+[^;]*\bTLSv1(?:\.1)?(?!\.2|\.3)", re.IGNORECASE)


def _scan_nginx(text: str, path: str) -> List[Finding]:
    out: List[Finding] = []
    for line_no, line in enumerate(text.splitlines(), 1):
        if "ssl_protocols" not in line:
            continue
        m = _LEGACY_TLS.search(line)
        if m:
            out.append(Finding(
                rule_id="SG-CFG-005", title="Legacy TLS protocol enabled", severity="high",
                path=path, line=line_no, evidence=line.strip()[:80],
                message="TLSv1/TLSv1.1 are deprecated (RFC 8996) and vulnerable to downgrade attacks.",
                remediation="Use `ssl_protocols TLSv1.2 TLSv1.3;` with modern cipher suites.",
            ))
    return out


# ------------------------------------------------------- GitHub Actions

_EVENT_IN_SHELL = re.compile(r"\$\{\{\s*github\.event\.(issue|pull_request|comment|head_ref|ref)\b")
# `on: pull_request_target` (inline) or a block-style trigger line.
_PULL_TARGET = re.compile(r"\bpull_request_target\b")
# Workflow steps are YAML list items: `- uses: owner/repo@v1`.
_UNPINNED_ACTION = re.compile(r"^\s*(?:-\s*)?uses:\s*(?P<action>[\w.-]+/[\w.-]+)@(?P<ref>v\d+|main|master)\b")


def _scan_workflow(text: str, path: str) -> List[Finding]:
    out: List[Finding] = []
    lines = text.splitlines()

    # Track shell blocks (`run:`) so event-context interpolation is only
    # flagged where it actually reaches a shell.
    in_shell = False
    shell_indent = 0
    for line_no, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue

        body = ""
        run_match = re.match(r"^(\s*)run:\s*(.*)$", raw)
        if run_match:
            in_shell = True
            shell_indent = len(run_match.group(1))
            body = run_match.group(2).strip()
        elif in_shell:
            indent = len(raw) - len(raw.lstrip())
            if stripped and indent <= shell_indent:
                in_shell = False  # dedented out of the block
            else:
                body = raw

        m = _EVENT_IN_SHELL.search(body)
        if m:
            out.append(Finding(
                rule_id="SG-CFG-006", title="Untrusted event data in shell context", severity="high",
                path=path, line=line_no, evidence=body.strip()[:100],
                message=f"Attacker-controlled `github.event.{m.group(1)}.*` reaches a shell; crafted PRs/issues can inject commands.",
                remediation="Pass event data via `env:` and reference it as `$FOO`; never interpolate into `run:` shells unquoted.",
            ))

    if _PULL_TARGET.search(text):
        has_head = "github.event.head_ref" in text or "github.sha" in text
        first_line = next((i for i, l in enumerate(lines, 1) if "pull_request_target:" in l), 0)
        if has_head:
            out.append(Finding(
                rule_id="SG-CFG-007", title="pull_request_target with untrusted ref", severity="high",
                path=path, line=first_line, evidence="pull_request_target:",
                message="pull_request_target runs with write secrets; checking out the PR head (or github.sha) executes attacker code.",
                remediation="Pin `ref:` to a trusted base branch or verify the commit before checkout.",
            ))

    for line_no, raw in enumerate(lines, 1):
        m = _UNPINNED_ACTION.search(raw)
        if m:
            out.append(Finding(
                rule_id="SG-CFG-008", title="Unpinned GitHub Action version", severity="low",
                path=path, line=line_no, evidence=raw.strip()[:100],
                message=f"`uses: {m.group('action')}@{m.group('ref')}` can silently change under you.",
                remediation="Pin actions to a full commit SHA with a version comment for reviewability.",
            ))

    return out


def _applies_compose(path: str) -> bool:
    return _is_compose(path)


def _applies_k8s(path: str) -> bool:
    return _is_k8s_yaml(path)


def _applies_nginx(path: str) -> bool:
    return "nginx" in path.lower() or (path.endswith(".conf") and "ssl" in path.lower())


def _applies_workflow(path: str) -> bool:
    return _is_workflow(path)


register(
    Check("SG-CFG-01", "Docker Compose hardening", _applies_compose, _scan_compose),
    Check("SG-CFG-02", "Kubernetes pod security", _applies_k8s, _scan_k8s),
    Check("SG-CFG-03", "nginx TLS configuration", _applies_nginx, _scan_nginx),
    Check("SG-CFG-04", "GitHub Actions supply chain", _applies_workflow, _scan_workflow),
)
