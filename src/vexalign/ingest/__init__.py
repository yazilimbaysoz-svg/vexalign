# vexalign — SBOM/VEX consistency oracle
# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Document ingest for SBOM and VEX formats."""

from __future__ import annotations

from .sbom import load_sbom
from .vex import load_vex

__all__ = ["load_sbom", "load_vex"]
