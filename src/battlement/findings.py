"""Core data model for battlement findings."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Dict

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_ORDER = {name: idx for idx, name in enumerate(SEVERITIES)}
SEVERITY_WEIGHTS = {"info": 1, "low": 2, "medium": 5, "high": 12, "critical": 25}


@dataclass(frozen=True)
class Finding:
    """A single security observation produced by a check.

    Attributes:
        rule_id: Stable identifier (e.g. ``SG-SEC-001``). Used in SARIF and CI gates.
        title: Short human-readable name of the issue class.
        severity: One of ``info|low|medium|high|critical``.
        path: File path relative to the scan root, forward slashes.
        line: 1-based line number; ``0`` means file-level finding.
        column: 1-based column offset; ``0`` means not applicable.
        evidence: Masked snippet of the offending text (never full secrets).
        message: What was found and why it matters.
        remediation: Concrete, actionable fix.
    """

    rule_id: str
    title: str
    severity: str
    path: str
    line: int = 0
    column: int = 0
    evidence: str = ""
    message: str = ""
    remediation: str = ""

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_ORDER:
            raise ValueError(f"unknown severity: {self.severity!r}")
        if self.line < 0 or self.column < 0:
            raise ValueError("line and column must be >= 0")

    @property
    def score(self) -> int:
        """Weighted contribution to the aggregate risk score."""
        return SEVERITY_WEIGHTS[self.severity]

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["score"] = self.score
        return data


def mask_secret(value: str, keep: int = 4) -> str:
    """Mask the middle of a secret so reports do not leak it.

    Example: ``mask_secret("supersecretvalue123")`` -> ``'supe…23'``.
    """
    if len(value) <= keep * 2 + 3:
        return value[:keep] + "***"
    return f"{value[:keep]}…{value[-2:]}"


def grade(score: int) -> str:
    """Map an aggregate risk score to a letter grade (A+ is best)."""
    if score == 0:
        return "A+"
    if score <= 5:
        return "A"
    if score <= 15:
        return "B"
    if score <= 40:
        return "C"
    if score <= 90:
        return "D"
    return "F"
