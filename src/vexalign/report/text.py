# vexalign — SBOM/VEX consistency oracle
# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Human-readable text renderer."""

from __future__ import annotations

from ..models import Finding
from .summary import ReportMeta, gate_label, highest_severity, summarize


def render_text(findings: list[Finding], meta: ReportMeta) -> str:
    lines: list[str] = []
    lines.append(
        f"vexalign {meta.tool_version} - Baysöz Labs <baysozlabs@proton.me>"
    )
    lines.append(
        f"as-of: {meta.as_of} | SBOM: {len(meta.sbom_paths)} file(s), "
        f"{meta.component_count} component(s) | VEX: {len(meta.vex_paths)} file(s), "
        f"{meta.statement_count} statement(s)"
    )
    lines.append("")
    if not findings:
        lines.append("No findings.")
    else:
        for finding in findings:
            location = finding.path
            if finding.index is not None:
                location = f"{location}#{finding.index}"
            lines.append(f"[{finding.severity.value.upper()}] {finding.rule_id} {location}")
            lines.append(f"    {finding.message}")
    lines.append("")
    counts = summarize(findings)
    ordered = ", ".join(f"{key} {counts[key]}" for key in counts)
    lines.append(f"Summary: {len(findings)} finding(s) - {ordered}")
    top = highest_severity(findings)
    lines.append(
        f"Highest severity: {top.value if top else 'none'} | fail-on: {gate_label(meta.fail_on)}"
    )
    lines.append(f"Gate: {'FAIL' if meta.gate_failed else 'PASS'}")
    return "\n".join(lines) + "\n"
