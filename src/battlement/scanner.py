"""File discovery and safe text reading for battlement scans."""
from __future__ import annotations

import os
import stat
from typing import Iterator, List, Optional, Tuple

#: Directory names that never contain meaningful source.
SKIP_DIRS = {
    ".git", ".hg", ".svn", "__pycache__", "node_modules", ".venv", "venv",
    ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "dist", "build",
    ".idea", ".vscode", "vendor", ".eggs",
}

#: Hidden directories we still want to scan (CI workflows live here).
ALLOWED_HIDDEN_DIRS = {".github"}

#: Files larger than this are skipped (generated artifacts, blobs).
MAX_FILE_BYTES = 1_000_000


def iter_files(root: str) -> Iterator[Tuple[str, str]]:
    """Yield ``(relative_path, absolute_path)`` for scannable files under *root*.

    Deterministic ordering (sorted walk), skips VCS metadata, dependency
    trees and oversized/binary files. Hidden directories are skipped except
    ``.github``; dotfiles themselves are always kept (``.env``, ``.gitignore``).
    """
    root = os.path.abspath(root)
    if os.path.isfile(root):
        yield os.path.basename(root), root
        return

    for dirpath, dirnames, filenames in os.walk(root):
        keep: List[str] = []
        for name in sorted(dirnames):
            if name in SKIP_DIRS:
                continue
            if name.startswith(".") and name not in ALLOWED_HIDDEN_DIRS:
                continue
            keep.append(name)
        dirnames[:] = keep

        for name in sorted(filenames):
            absolute = os.path.join(dirpath, name)
            try:
                st = os.lstat(absolute)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if st.st_size > MAX_FILE_BYTES:
                continue
            relative = os.path.relpath(absolute, root).replace(os.sep, "/")
            yield relative, absolute


def read_text(path: str) -> Optional[str]:
    """Read *path* as text. Returns ``None`` for binary or unreadable files."""
    try:
        with open(path, "rb") as handle:
            raw = handle.read()
    except OSError:
        return None
    if b"\x00" in raw[:8192]:
        return None  # NUL byte early on => binary
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    try:
        return raw.decode("latin-1")
    except (UnicodeDecodeError, LookupError):
        return None
