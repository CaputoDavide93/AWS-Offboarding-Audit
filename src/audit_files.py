"""Create evidence files that only the current user can read."""

from __future__ import annotations

import os


def open_private(path: str, newline: str | None = None):
    """Open a text file for writing that only the current user can read."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        return os.fdopen(fd, "w", encoding="utf-8", newline=newline)
    except Exception:
        os.close(fd)
        raise
