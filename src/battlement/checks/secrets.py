"""Hardcoded credential detection (SG-SEC-*).

Patterns are tuned for low false-positive rates: provider-specific key
shapes first, then a conservative "credential-looking assignment" rule.
Evidence is always masked so reports do not re-leak the secret.
"""
from __future__ import annotations

import re
from typing import List

from ..findings import Finding, mask_secret
from . import Check, register

# (rule_id, title, severity, regex) — matched per line.
_PATTERNS = [
    ("SG-SEC-001", "AWS access key ID", "high",
     re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b")),
    ("SG-SEC-002", "GitHub token", "critical",
     re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b|\bgithub_pat_[A-Za-z0-9_]{22,255}\b")),
    ("SG-SEC-003", "OpenAI API key", "critical",
     re.compile(r"\bsk-proj-[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])|\bsk-[A-Za-z0-9]{20,}(?![A-Za-z0-9_-])")),
    ("SG-SEC-004", "Slack token", "high",
     re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("SG-SEC-005", "Google API key", "high",
     re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("SG-SEC-006", "Private key block", "critical",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")),
    ("SG-SEC-007", "JWT in source", "medium",
     re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b")),
]

# A long literal assigned to a credential-looking name.
_ASSIGN = re.compile(
    r"""(?ix)
    \b(password|passwd|pwd|secret|token|api[_-]?key|auth[_-]?key|access[_-]?key|client[_-]?secret)\b
    \s*[:=]\s*
    ["']([A-Za-z0-9+/=_\-]{12,})["']
"""
)

_SKIP_EXTENSIONS = {
    "png", "jpg", "jpeg", "gif", "ico", "pdf", "zip", "gz", "tgz", "tar",
    "wasm", "pyc", "so", "dll", "exe", "bin", "mp4", "webp",
}


def _applies(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    if "." not in name:
        return True
    ext = name.rsplit(".", 1)[-1].lower()
    return ext not in _SKIP_EXTENSIONS


def _scan(text: str, path: str) -> List[Finding]:
    out: List[Finding] = []
    for line_no, line in enumerate(text.splitlines(), 1):
        for rule_id, title, severity, rx in _PATTERNS:
            match = rx.search(line)
            if not match:
                continue
            snippet = match.group(0)
            out.append(Finding(
                rule_id=rule_id,
                title=title,
                severity=severity,
                path=path,
                line=line_no,
                column=line.index(snippet) + 1,
                evidence=mask_secret(snippet),
                message=f"Possible hardcoded credential: {title}.",
                remediation="Move the value to a secret manager or environment variable and rotate it.",
            ))
        assign = _ASSIGN.search(line)
        if assign:
            out.append(Finding(
                rule_id="SG-SEC-008",
                title="Credential-looking assignment",
                severity="medium",
                path=path,
                line=line_no,
                column=1,
                evidence=f"{assign.group(1)}={mask_secret(assign.group(2))}",
                message="A long literal is assigned to a credential-looking name.",
                remediation="Load the value from environment or a secrets store at runtime.",
            ))
    return out


register(Check("SG-SEC", "Hardcoded credentials", _applies, _scan))
