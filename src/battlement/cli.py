"""Command-line interface for battlement.

Exit codes:
    0 — scan completed, no findings at or above ``--fail-on`` severity
    1 — scan completed with findings at or above the threshold (CI gate)
    2 — usage error (bad path, unknown format, ...)
"""
from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

from . import __version__
from .checks import run_checks
from .findings import Finding, SEVERITY_ORDER
from .report import write_report
from .scanner import iter_files, read_text


def scan_path(root: str) -> tuple[List[Finding], int]:
    """Scan *root* and return ``(findings, files_scanned)``."""
    findings: List[Finding] = []
    scanned = 0
    for relpath, abspath in iter_files(root):
        text = read_text(abspath)
        if text is None:
            continue
        scanned += 1
        findings.extend(run_checks(relpath, text))
    return findings, scanned


def scan_paths(roots: List[str]) -> tuple[List[Finding], int]:
    """Scan several roots; aggregate findings and file counts."""
    findings: List[Finding] = []
    scanned = 0
    for root in roots:
        found, count = scan_path(root)
        findings.extend(found)
        scanned += count
    return findings, scanned


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="battlement",
        description="Unified security posture scanner: secrets, config drift and "
                    "AI-agent attack surface in one prioritized report.",
        epilog="Exit codes: 0 clean · 1 findings at/above --fail-on · 2 usage error",
    )
    parser.add_argument("paths", nargs="*", default=["."], metavar="PATH",
                        help="files/directories to scan (default: current directory)")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text",
                        dest="fmt", help="report format (default: text)")
    parser.add_argument("--fail-on", choices=tuple(SEVERITY_ORDER), default="high",
                        help="gate the exit code at this severity or above (default: high)")
    parser.add_argument("-q", "--quiet", action="store_true",
                        help="suppress the report; only set the exit code")
    parser.add_argument("--version", action="version", version=f"battlement {__version__}")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    roots = [os.path.abspath(p) for p in args.paths]
    missing = [p for p in roots if not os.path.exists(p)]
    if missing:
        print(f"battlement: error: path does not exist: {missing[0]}", file=sys.stderr)
        return 2

    try:
        findings, scanned = scan_paths(roots)
    except OSError as exc:
        print(f"battlement: error: {exc}", file=sys.stderr)
        return 2

    if not args.quiet:
        write_report(findings, scanned, roots[0], fmt=args.fmt)

    threshold = SEVERITY_ORDER[args.fail_on]
    gated = [f for f in findings if SEVERITY_ORDER[f.severity] >= threshold]
    return 1 if gated else 0


if __name__ == "__main__":
    raise SystemExit(main())
