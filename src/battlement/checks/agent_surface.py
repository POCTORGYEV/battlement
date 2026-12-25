"""AI-agent attack surface checks (SG-AI-*).

2025-2026 reality: repos are read by LLM coding agents, CI bots and code
review assistants. This module detects content that manipulates or hides
from those readers — Trojan Source locale tricks, hidden Unicode, prompt
injection aimed at AI tools, and dynamic code execution sinks.
"""
from __future__ import annotations

import re
from typing import List

from ..findings import Finding
from . import Check, register

_CODE_EXTENSIONS = {
    "py", "js", "jsx", "ts", "tsx", "go", "rs", "java", "c", "h", "cpp",
    "hpp", "cs", "rb", "php", "sh", "bash", "zsh", "pl", "lua", "kt", "swift",
}

_DOC_EXTENSIONS = {"md", "rst", "txt"}


def _name(path: str) -> str:
    return path.rsplit("/", 1)[-1].lower()


def _ext(path: str) -> str:
    name = _name(path)
    if "." not in name:
        return ""
    return name.rsplit(".", 1)[-1]


# ------------------------------------------------- hidden unicode (SG-AI-001)

_HIDDEN_CHARS = {
    "\u200b": "zero-width space",
    "\u200c": "zero-width non-joiner",
    "\u200d": "zero-width joiner",
    "\ufeff": "BOM / zero-width no-break space",
    "\u202a": "left-to-right embedding override",
    "\u202b": "right-to-left embedding override",
    "\u202c": "pop directional formatting",
    "\u202d": "left-to-right override",
    "\u202e": "right-to-left override",
    "\u2066": "left-to-right isolate",
    "\u2067": "right-to-left isolate",
    "\u2068": "first strong isolate",
    "\u2069": "pop directional isolate",
}


def _scan_hidden_unicode(text: str, path: str) -> List[Finding]:
    out: List[Finding] = []
    seen = set()
    for line_no, line in enumerate(text.splitlines(), 1):
        for char, label in _HIDDEN_CHARS.items():
            if char not in line or (line_no, char) in seen:
                continue
            # A BOM at the very start of a file is legitimate.
            if char == "\ufeff" and line_no == 1 and text.startswith("\ufeff"):
                continue
            seen.add((line_no, char))
            out.append(Finding(
                rule_id="SG-AI-001", title=f"Invisible character: {label}", severity="high",
                path=path, line=line_no, evidence=repr(char),
                message=f"Line contains a {label} (U+{ord(char):04X}) — invisible to humans and many AI reviewers.",
                remediation="Remove the hidden character; if intentional (e.g. RTL text), document why it is there.",
            ))
    return out


# ------------------------------------------------- Trojan Source (SG-AI-002)

_LOCALE_SORT = re.compile(
    r"\b(localeCompare|Intl\.Collator|locale\.(strcoll|strxfrm)|use_collation|"
    r"String\.prototype\.localeCompare|sorted\(.*key=.*locale)\b",
    re.IGNORECASE,
)


def _scan_trojan_source(text: str, path: str) -> List[Finding]:
    out: List[Finding] = []
    for line_no, line in enumerate(text.splitlines(), 1):
        m = _LOCALE_SORT.search(line)
        if m:
            out.append(Finding(
                rule_id="SG-AI-002", title="Locale-dependent ordering (Trojan Source)", severity="medium",
                path=path, line=line_no, evidence=m.group(0),
                message="Locale-aware collation can reorder identifiers differently per environment — the basis of Trojan Source attacks.",
                remediation="Sort with explicit byte/codepoint order for security-relevant decisions; pin locale in CI.",
            ))
    return out


# ------------------------------------------- prompt injection (SG-AI-003)

_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.IGNORECASE),
    re.compile(r"you\s+are\s+now\s+(an?\s+)?(unrestricted|DAN|jailbroken)", re.IGNORECASE),
    re.compile(r"\b(system|assistant)\s*:\s*(you must|reveal|output your system prompt)", re.IGNORECASE),
]


def _scan_prompt_injection(text: str, path: str) -> List[Finding]:
    out: List[Finding] = []
    for line_no, line in enumerate(text.splitlines(), 1):
        for rx in _INJECTION_PATTERNS:
            m = rx.search(line)
            if not m:
                continue
            out.append(Finding(
                rule_id="SG-AI-003", title="Prompt-injection-like instruction", severity="low",
                path=path, line=line_no, evidence=m.group(0)[:80],
                message="Text that reads like an instruction to an LLM. Harmless if intentional; suspicious in untrusted content.",
                remediation="If this repo feeds AI agents, review whether the text should be sanitized or quoted as data.",
            ))
    return out


# --------------------------------------------- dynamic execution (SG-AI-004)

_EXEC_SINKS = [
    ("eval(", "Python/JS eval()"),
    ("exec(", "dynamic exec()"),
    ("new Function(", "Function constructor"),
    ("pickle.loads", "unsafe deserialization (pickle)"),
    ("yaml.load(", "YAML load without SafeLoader"),
]


def _scan_exec_sinks(text: str, path: str) -> List[Finding]:
    ext = _ext(path)
    if ext not in {"py", "js", "jsx", "ts", "tsx"} and not (ext == "" and _name(path).startswith(("app.", "main."))):
        return []
    out: List[Finding] = []
    for line_no, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("#") or stripped.startswith("//"):
            continue
        for needle, label in _EXEC_SINKS:
            if needle not in line:
                continue
            # yaml.load is fine when immediately followed by SafeLoader.
            if needle == "yaml.load(" and re.search(r"yaml\.load\([^)]*SafeLoader", line):
                continue
            out.append(Finding(
                rule_id="SG-AI-004", title=f"Dynamic code execution: {label}", severity="medium",
                path=path, line=line_no, evidence=stripped[:100],
                message="Dynamic execution of data-derived strings is a classic injection sink.",
                remediation="Prefer static dispatch (dict lookup, importlib) or validate input against an allowlist first.",
            ))
    return out


def _applies_code(path: str) -> bool:
    return _ext(path) in _CODE_EXTENSIONS


def _applies_any_text(path: str) -> bool:
    ext = _ext(path)
    return ext not in {"png", "jpg", "jpeg", "gif", "ico", "pdf", "zip", "gz", "wasm", "pyc"}


register(
    Check("SG-AI-01", "Hidden Unicode", _applies_any_text, _scan_hidden_unicode),
    Check("SG-AI-02", "Trojan Source locale tricks", _applies_code, _scan_trojan_source),
    Check("SG-AI-03", "Prompt injection in content", _applies_any_text, _scan_prompt_injection),
    Check("SG-AI-04", "Dynamic execution sinks", _applies_code, _scan_exec_sinks),
)
