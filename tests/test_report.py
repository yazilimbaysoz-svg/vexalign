# vexalign — SBOM/VEX consistency oracle
# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Tests for the text, JSON and SARIF renderers."""

from __future__ import annotations

import json

from vexalign.models import Finding, Severity
from vexalign.report import (
    ReportMeta,
    gate_failed,
    render_json,
    render_sarif,
    render_text,
    summarize,
)
from vexalign.rules import RULES


def _meta(fail_on: Severity | None = Severity.HIGH, gate: bool = True) -> ReportMeta:
    return ReportMeta(
        tool_version="0.1.0",
        sbom_paths=("sbom.json",),
        vex_paths=("vex.json",),
        component_count=2,
        statement_count=1,
        fail_on=fail_on,
        gate_failed=gate,
        as_of="2026-12-06T00:00:00+00:00",
    )


def _findings() -> list[Finding]:
    return [
        Finding(
            rule_id="VA001",
            severity=Severity.HIGH,
            message="orphan product",
            path="vex.json",
            component="pkg:npm/evil@1.0.0",
            vuln_id="CVE-2024-9999",
            index=0,
        ),
        Finding(
            rule_id="VA010",
            severity=Severity.LOW,
            message="unversioned component",
            path="sbom.json",
            component="pkg:npm/lodash",
            index=1,
        ),
    ]


def test_summarize_includes_all_severities() -> None:
    counts = summarize(_findings())
    assert counts["high"] == 1
    assert counts["low"] == 1
    assert counts["critical"] == 0
    assert counts["info"] == 0


def test_gate_failed_thresholds() -> None:
    findings = _findings()
    assert gate_failed(findings, None) is False
    assert gate_failed(findings, Severity.CRITICAL) is False
    assert gate_failed(findings, Severity.HIGH) is True
    assert gate_failed(findings, Severity.LOW) is True


def test_render_text_contains_attribution_and_gate() -> None:
    text = render_text(_findings(), _meta())
    assert "Baysöz Labs <baysozlabs@proton.me>" in text
    assert "VA001" in text
    assert "Gate: FAIL" in text


def test_render_text_empty_pass() -> None:
    text = render_text([], _meta(fail_on=None, gate=False))
    assert "No findings." in text
    assert "Gate: PASS" in text


def test_render_json_is_stable_and_attributed() -> None:
    first = render_json(_findings(), _meta())
    second = render_json(_findings(), _meta())
    assert first == second
    payload = json.loads(first)
    assert payload["tool"]["vendor"] == "Baysöz Labs"
    assert payload["tool"]["contact"] == "baysozlabs@proton.me"
    assert payload["summary"]["total"] == 2
    assert payload["summary"]["bySeverity"]["high"] == 1
    assert payload["summary"]["gateFailed"] is True
    assert payload["findings"][0]["ruleTitle"] == RULES["VA001"].title


def test_render_sarif_structure() -> None:
    payload = json.loads(render_sarif(_findings(), _meta()))
    assert payload["version"] == "2.1.0"
    run = payload["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "vexalign"
    assert driver["organization"] == "Baysöz Labs"
    assert len(driver["rules"]) == len(RULES)
    rule_ids = [rule["id"] for rule in driver["rules"]]
    assert rule_ids == sorted(rule_ids)
    assert len(run["results"]) == 2
    for result in run["results"]:
        assert driver["rules"][result["ruleIndex"]]["id"] == result["ruleId"]
    high_result = next(result for result in run["results"] if result["ruleId"] == "VA001")
    assert high_result["level"] == "error"
    low_result = next(result for result in run["results"] if result["ruleId"] == "VA010")
    assert low_result["level"] == "note"


def test_render_sarif_empty() -> None:
    payload = json.loads(render_sarif([], _meta(fail_on=None, gate=False)))
    assert payload["runs"][0]["results"] == []
