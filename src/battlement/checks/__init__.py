"""Check registry for battlement.

Each check module self-registers :class:`Check` objects here. A check is a
pure function over ``(text, relative_path)`` and must never raise on valid
input — the runner isolates crashes so one broken rule cannot kill a scan.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, List

from ..findings import Finding


@dataclass(frozen=True)
class Check:
    """A named detection rule group.

    Attributes:
        rule_id: Prefix used in internal error reporting (e.g. ``SG-SEC``).
        title: Human-readable description of the rule group.
        applies: Predicate over a relative file path; ``False`` skips the scan.
        scan: ``(text, relpath) -> list[Finding]`` — must be deterministic.
    """

    rule_id: str
    title: str
    applies: Callable[[str], bool]
    scan: Callable[[str, str], List[Finding]]


CHECKS: List[Check] = []


def register(*checks: Check) -> None:
    """Append checks to the global registry (called by check modules)."""
    CHECKS.extend(checks)


# Submodules import `register` from this package and self-register on load.
from . import agent_surface, config, hygiene, secrets  # noqa: E402,F401


def run_checks(relpath: str, text: str) -> List[Finding]:
    """Run every applicable check against *text*; collect findings."""
    findings: List[Finding] = []
    for check in CHECKS:
        try:
            if not check.applies(relpath):
                continue
            found = check.scan(text, relpath)
        except Exception as exc:  # defensive: a rule bug must not abort the scan
            findings.append(Finding(
                rule_id="SG-INT-001",
                title=f"Internal error in {check.rule_id}",
                severity="info",
                path=relpath,
                message=f"{type(exc).__name__}: {exc}",
                remediation="Report this to the battlement maintainers.",
            ))
            continue
        findings.extend(found)
    return findings
