# vexalign — SBOM/VEX consistency oracle
# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Reporting primitives shared by the text, JSON and SARIF renderers."""

from __future__ import annotations

from dataclasses import dataclass

from ..models import Finding, Severity

SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)


@dataclass(frozen=True)
class ReportMeta:
    """Context needed by every renderer."""

    tool_version: str
    sbom_paths: tuple[str, ...]
    vex_paths: tuple[str, ...]
    component_count: int
    statement_count: int
    fail_on: Severity | None
    gate_failed: bool
    as_of: str


def summarize(findings: list[Finding]) -> dict[str, int]:
    """Return counts per severity, always including every severity key."""

    counts = {severity.value: 0 for severity in SEVERITY_ORDER}
    for finding in findings:
        counts[finding.severity.value] += 1
    return counts


def highest_severity(findings: list[Finding]) -> Severity | None:
    if not findings:
        return None
    return max((finding.severity for finding in findings), key=lambda sev: sev.rank)


def gate_failed(findings: list[Finding], fail_on: Severity | None) -> bool:
    if fail_on is None:
        return False
    return any(finding.severity.rank >= fail_on.rank for finding in findings)


def gate_label(fail_on: Severity | None) -> str:
    return "none" if fail_on is None else fail_on.value
