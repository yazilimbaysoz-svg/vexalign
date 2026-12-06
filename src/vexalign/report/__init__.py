# vexalign — SBOM/VEX consistency oracle
# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Output renderers."""

from __future__ import annotations

from .json_report import render_json
from .sarif import render_sarif
from .summary import ReportMeta, gate_failed, highest_severity, summarize
from .text import render_text

__all__ = [
    "ReportMeta",
    "gate_failed",
    "highest_severity",
    "render_json",
    "render_sarif",
    "render_text",
    "summarize",
]
