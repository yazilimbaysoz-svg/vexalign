# vexalign — SBOM/VEX consistency oracle
# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""SARIF 2.1.0 renderer for GitHub code scanning and CI gate integrations."""

from __future__ import annotations

import json

from ..models import Finding, sarif_level
from ..rules import RULES
from .summary import ReportMeta

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_HELP_BASE = "https://github.com/yazilimbaysoz-svg/vexalign/blob/main/docs/rules.md"
_INFORMATION_URI = "https://github.com/yazilimbaysoz-svg/vexalign"


def _rule_descriptor(rule_id: str) -> dict[str, object]:
    rule = RULES[rule_id]
    return {
        "id": rule.id,
        "name": rule.title.replace(" ", ""),
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": rule.description},
        "helpUri": f"{_HELP_BASE}#{rule.id.lower()}",
        "defaultConfiguration": {"level": sarif_level(rule.severity)},
        "properties": {
            "tags": list(rule.tags),
            "defaultSeverity": rule.severity.value,
        },
    }


def render_sarif(findings: list[Finding], meta: ReportMeta) -> str:
    order = sorted(RULES)
    index_of = {rule_id: position for position, rule_id in enumerate(order)}
    rules = [_rule_descriptor(rule_id) for rule_id in order]
    results: list[dict[str, object]] = []
    for finding in findings:
        fingerprint = "|".join(
            [
                finding.rule_id,
                finding.path,
                str(finding.index if finding.index is not None else -1),
                finding.vuln_id or "",
                finding.component or "",
            ]
        )
        results.append(
            {
                "ruleId": finding.rule_id,
                "ruleIndex": index_of[finding.rule_id],
                "level": sarif_level(finding.severity),
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.path},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "partialFingerprints": {"vexalignFinding/v1": fingerprint},
                "properties": {
                    "severity": finding.severity.value,
                    "component": finding.component,
                    "vulnerability": finding.vuln_id,
                },
            }
        )
    payload = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "vexalign",
                        "version": meta.tool_version,
                        "semanticVersion": meta.tool_version,
                        "informationUri": _INFORMATION_URI,
                        "organization": "Baysöz Labs",
                        "rules": rules,
                    }
                },
                "automationDetails": {"id": "vexalign/"},
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "gateFailed": meta.gate_failed,
                            "failOn": meta.fail_on.value if meta.fail_on else "none",
                            "contact": "baysozlabs@proton.me",
                        },
                    }
                ],
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
