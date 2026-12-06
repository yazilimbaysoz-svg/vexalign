# vexalign — SBOM/VEX consistency oracle
# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Safe, dependency-free JSON loading helpers."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .errors import InputError


def load_json(path: str) -> Any:
    """Load a JSON document from ``path`` with actionable error messages."""

    candidate = Path(path)
    if not candidate.is_file():
        raise InputError(f"input is not a file: {path}")
    try:
        text = candidate.read_text(encoding="utf-8")
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc}") from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise InputError(f"invalid JSON in {path}: {exc}") from exc
