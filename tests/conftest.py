# vexalign — SBOM/VEX consistency oracle
# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Shared pytest fixtures for the vexalign test suite."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest


@pytest.fixture
def write_json(tmp_path: Path) -> Callable[[str, object], str]:
    def _write(name: str, payload: object) -> str:
        target = tmp_path / name
        target.write_text(json.dumps(payload), encoding="utf-8")
        return str(target)

    return _write
