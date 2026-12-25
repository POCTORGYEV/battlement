"""Dependency & repo hygiene checks (SG-HYG-*).

Low-noise signals that small teams consistently miss: unpinned dependencies,
debug mode left on in production configs, hardcoded internal endpoints and
security-relevant TODOs.
"""
from __future__ import annotations

import re
from typing import List

from ..findings import Finding
from . import Check, register


def _name(path: str) -> str:
    return path.rsplit("/", 1)[-1].lower()


# ------------------------------------------- unpinned deps (SG-HYG-001)

_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*(\[[^\]]*\])?\s*$")
_REQ_PINNED = re.compile(
    r"^\s*[A-Za-z0-9_.\-]+\s*(\[[^\]]*\])?\s*(==|===|~=|>=.*<|<=.*>)",
)


def _scan_requirements(text: str, path: str) -> List[Finding]:
    out: List[Finding] = []
    for line_no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        m = _REQ_LINE.match(line)
        if m and not _REQ_PINNED.match(line):
            out.append(Finding(
                rule_id="SG-HYG-001", title=f"Unpinned dependency: {m.group(1)}", severity="low",
                path=path, line=line_no, evidence=line[:80],
                message="Range-less requirements can pull a different (possibly compromised) version tomorrow.",
                remediation="Pin with `==x.y.z` or generate a lockfile and install from it in CI/CD.",
            ))
    return out


# ------------------------------------------------- debug mode (SG-HYG-002)

_DEBUG_PY = re.compile(r"^\s*(?:DEBUG|debug)\s*=\s*True\b")
_DEBUG_JSON = re.compile(r'"debug"\s*:\s*true')


def _scan_debug(text: str, path: str) -> List[Finding]:
    out: List[Finding] = []
    for line_no, raw in enumerate(text.splitlines(), 1):
        if _DEBUG_PY.search(raw) or _DEBUG_JSON.search(raw):
            out.append(Finding(
                rule_id="SG-HYG-002", title="Debug mode enabled", severity="medium",
                path=path, line=line_no, evidence=raw.strip()[:80],
                message="Debug builds leak stack traces, settings and sometimes credentials.",
                remediation="Drive DEBUG from the environment; ensure production deploys set it to false.",
            ))
    return out


# --------------------------------------------- internal IPs (SG-HYG-003)

_INTERNAL_IP = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"
)


def _scan_internal_ips(text: str, path: str) -> List[Finding]:
    out: List[Finding] = []
    for line_no, raw in enumerate(text.splitlines(), 1):
        m = _INTERNAL_IP.search(raw)
        if not m or raw.lstrip().startswith("#"):
            continue
        out.append(Finding(
            rule_id="SG-HYG-003", title="Hardcoded internal IP address", severity="info",
            path=path, line=line_no, evidence=m.group(0),
            message="Internal addresses in source leak network topology and can pin code to one environment.",
            remediation="Use service discovery or a configurable endpoint (env var / config file).",
        ))
    return out


# ------------------------------------------- security TODOs (SG-HYG-004)

_SEC_TODO = re.compile(
    r"\b(TODO|FIXME|HACK|XXX)\b.*\b(auth|authenticat|secret|password|credential|"
    r"bypass|insecure|vulnerab|exploit|inject)",
    re.IGNORECASE,
)


def _scan_security_todos(text: str, path: str) -> List[Finding]:
    out: List[Finding] = []
    for line_no, raw in enumerate(text.splitlines(), 1):
        m = _SEC_TODO.search(raw)
        if m:
            out.append(Finding(
                rule_id="SG-HYG-004", title="Security-relevant TODO left open", severity="info",
                path=path, line=line_no, evidence=raw.strip()[:100],
                message="A known security gap is documented but unresolved.",
                remediation="Track it in the issue tracker with an owner and due date; remove the comment once fixed.",
            ))
    return out


def _applies_requirements(path: str) -> bool:
    return _name(path) in {"requirements.txt", "requirements-dev.txt", "requirements_dev.txt"}


def _applies_settings(path: str) -> bool:
    name = _name(path)
    ext = name.rsplit(".", 1)[-1] if "." in name else ""
    return (ext == "py" and ("settings" in name or "config" in name)) or \
           (ext == "json" and name in {"package.json", "config.json"})


def _applies_code(path: str) -> bool:
    ext = path.rsplit(".", 1)[-1].lower() if "." in path else ""
    return ext not in {"png", "jpg", "jpeg", "gif", "ico", "pdf", "zip", "gz", "wasm", "pyc"}


register(
    Check("SG-HYG-01", "Unpinned Python dependencies", _applies_requirements, _scan_requirements),
    Check("SG-HYG-02", "Debug mode in config", _applies_settings, _scan_debug),
    Check("SG-HYG-03", "Hardcoded internal IPs", _applies_code, _scan_internal_ips),
    Check("SG-HYG-04", "Security TODOs", _applies_code, _scan_security_todos),
)
