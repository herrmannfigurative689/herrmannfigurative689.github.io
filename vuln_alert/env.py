"""Reading settings from environment variables.

GitHub secrets can't be empty, so the repository is set up with placeholder values (CHANGE_ME)
that the owner replaces in the GitHub UI. A placeholder counts as "not set", so the pipeline
waits quietly instead of trying to log in with it.
"""
from __future__ import annotations

import os

PLACEHOLDERS = {"", "CHANGE_ME", "CHANGEME", "TODO", "REPLACE_ME", "-"}


def is_placeholder(value: str | None) -> bool:
    return (value or "").strip().upper() in PLACEHOLDERS


def env(name: str, default: str = "") -> str:
    v = os.environ.get(name, "")
    return default if is_placeholder(v) else v.strip()
