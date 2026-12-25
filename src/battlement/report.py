"""Report rendering: human-readable terminal output, JSON and SARIF 2.1.0."""
from __future__ import annotations

import json
import sys
from typing import List, Optional

from . import __version__
from .findings import Finding, SEVERITY_ORDER, grade

_RULE_INFO_URI = "https://github.com/POCTORGYEV/battlement#rules"

_SARIF_LEVELS = {"info": "note", "low": "note", "medium": "warning", "high": "error", "critical": "error"}


def _color_for(severity: str) -> int:
    return {
        "info": 36,      # cyan
        "low": 32,       # green
        "medium": 33,    # yellow
        "high": 91,      # red (bright)
        "critical": 95,  # magenta (bright)
    }[severity]


def render_text(findings: List[Finding], files_scanned: int, use_color: bool = True) -> str:
    """Render a grouped, severity-ordered report for the terminal."""
    if not use_color:
        colorize = lambda s, c: s  # noqa: E731

    def colorize(text: str, code: int) -> str:  # noqa: F811
        return f"\x1b[{code}m{text}\x1b[0m" if use_color else text

    lines: List[str] = []
    total_score = sum(f.score for f in findings)
    counts = {sev: 0 for sev in ("critical", "high", "medium", "low", "info")}
    for finding in findings:
        counts[finding.severity] += 1

    lines.append("")
    lines.append(colorize("battlement — security posture report", 1))
    lines.append(f"Files scanned: {files_scanned}   Findings: {len(findings)}   "
                 f"Risk score: {total_score} ({colorize(grade(total_score), 1)})")
    summary = "  ".join(
        colorize(f"{counts[sev]} {sev}", _color_for(sev)) for sev in ("critical", "high", "medium", "low", "info")
    )
    lines.append(summary)

    if not findings:
        lines.append(colorize("\nAll clear. No findings above the configured checks.", 32))
        return "\n".join(lines) + "\n"

    ordered = sorted(findings, key=lambda f: (-SEVERITY_ORDER[f.severity], f.path, f.line))
    for finding in ordered:
        color = _color_for(finding.severity)
        location = finding.path if not finding.line else f"{finding.path}:{finding.line}"
        lines.append("")
        lines.append(colorize(
            f"[{finding.severity.upper():<8}] {finding.rule_id}  {location}", color))
        lines.append(f"           {colorize(finding.title, 1)}")
        if finding.evidence:
            lines.append(f"           evidence: {finding.evidence}")
        if finding.message:
            lines.append(f"           {finding.message}")
        if finding.remediation:
            lines.append(colorize(f"           fix: {finding.remediation}", 36))

    lines.append("")
    return "\n".join(lines) + "\n"


def render_json(findings: List[Finding], files_scanned: int, root: str) -> str:
    payload = {
        "tool": "battlement",
        "version": __version__,
        "root": root,
        "files_scanned": files_scanned,
        "findings_total": len(findings),
        "risk_score": sum(f.score for f in findings),
        "grade": grade(sum(f.score for f in findings)),
        "findings": [f.to_dict() for f in sorted(
            findings, key=lambda x: (-SEVERITY_ORDER[x.severity], x.path, x.line))],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def render_sarif(findings: List[Finding]) -> str:
    """SARIF 2.1.0 — plugs straight into GitHub code scanning / CI gates."""
    rules = {}
    for finding in findings:
        if finding.rule_id not in rules:
            rules[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.title.replace(" ", "_").lower(),
                "shortDescription": {"text": finding.title},
                "helpUri": _RULE_INFO_URI + "#" + finding.rule_id.lower(),
                "defaultConfiguration": {"level": _SARIF_LEVELS[finding.severity]},
            }

    results = []
    for finding in findings:
        result = {
            "ruleId": finding.rule_id,
            "level": _SARIF_LEVELS[finding.severity],
            "message": {"text": f"{finding.title}. {finding.message}".strip()},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.path},
                    "region": {
                        "startLine": max(finding.line, 1),
                        "startColumn": max(finding.column, 1),
                    },
                }
            }],
        }
        if finding.remediation:
            result["properties"] = {"remediation": finding.remediation}
        results.append(result)

    payload = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "battlement",
                "version": __version__,
                "informationUri": "https://github.com/POCTORGYEV/battlement",
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def write_report(findings: List[Finding], files_scanned: int, root: str,
                 fmt: str = "text", stream=None) -> None:
    """Write the chosen report format to *stream* (default stdout)."""
    out = stream or sys.stdout
    if fmt == "json":
        print(render_json(findings, files_scanned, root), file=out, end="")
    elif fmt == "sarif":
        print(render_sarif(findings), file=out, end="")
    else:
        use_color = hasattr(out, "isatty") and out.isatty()
        print(render_text(findings, files_scanned, use_color=use_color), file=out, end="")
