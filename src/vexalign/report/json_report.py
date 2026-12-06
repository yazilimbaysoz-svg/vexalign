# vexalign — SBOM/VEX consistency oracle
# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Stable machine-readable JSON renderer."""

from __future__ import annotations

import json

from ..models import Finding
from ..rules import RULES
from .summary import ReportMeta, highest_severity, summarize


def render_json(findings: list[Finding], meta: ReportMeta) -> str:
    top = highest_severity(findings)
    payload = {
        "tool": {
            "name": "vexalign",
            "version": meta.tool_version,
            "vendor": "Baysöz Labs",
            "contact": "baysozlabs@proton.me",
        },
        "schemaVersion": "1.0",
        "asOf": meta.as_of,
        "inputs": {
            "sboms": list(meta.sbom_paths),
            "vex": list(meta.vex_paths),
        },
        "summary": {
            "total": len(findings),
            "bySeverity": summarize(findings),
            "highestSeverity": top.value if top else None,
            "failOn": meta.fail_on.value if meta.fail_on else "none",
            "gateFailed": meta.gate_failed,
        },
        "findings": [
            {
                "ruleId": finding.rule_id,
                "ruleTitle": RULES[finding.rule_id].title,
                "severity": finding.severity.value,
                "message": finding.message,
                "path": finding.path,
                "component": finding.component,
                "vulnerability": finding.vuln_id,
                "index": finding.index,
            }
            for finding in findings
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
