# vexalign — SBOM/VEX consistency oracle
# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Rule-by-rule tests for the reconciliation engine."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from vexalign.models import (
    Component,
    Finding,
    SbomDocument,
    Severity,
    VexDocument,
    VexStatement,
)
from vexalign.reconcile import ScanConfig, reconcile

FIXED_AS_OF = datetime(2026, 12, 6, 0, 0, 0, tzinfo=timezone.utc)


def _component(**overrides: Any) -> Component:
    base: dict[str, Any] = {
        "source": "sbom.json",
        "index": 0,
        "purl": "pkg:npm/lodash@4.17.21",
        "name": "lodash",
        "version": "4.17.21",
    }
    base.update(overrides)
    return Component(**base)


def _statement(**overrides: Any) -> VexStatement:
    base: dict[str, Any] = {
        "source": "vex.json",
        "index": 0,
        "vuln_id": "CVE-2024-1234",
        "status": "affected",
        "product_raw": "pkg:npm/lodash@4.17.21",
        "product_purl": "pkg:npm/lodash@4.17.21",
        "product_version": "4.17.21",
        "timestamp": "2026-12-01T00:00:00Z",
    }
    base.update(overrides)
    return VexStatement(**base)


def _run(
    components: list[Component],
    statements: list[VexStatement],
    *,
    max_age_days: int = 365,
    known_refs: set[str] | None = None,
    dependency_refs: dict[str, list[str]] | None = None,
) -> list[Finding]:
    sbom = SbomDocument(
        path="sbom.json",
        format="cyclonedx",
        components=components,
        dependency_refs=dependency_refs or {},
        known_refs=known_refs or set(),
    )
    vex = VexDocument(path="vex.json", format="openvex", statements=statements)
    config = ScanConfig(max_age_days=max_age_days, as_of=FIXED_AS_OF)
    return reconcile([sbom], [vex], config)


def _rule_ids(findings: list[Finding]) -> list[str]:
    return [finding.rule_id for finding in findings]


def test_va001_orphan_clearing_is_high() -> None:
    findings = _run(
        [_component()],
        [
            _statement(
                status="not_affected",
                justification="vulnerable_code_not_present",
                product_raw="pkg:npm/evil@1.0.0",
                product_purl="pkg:npm/evil@1.0.0",
                product_version="1.0.0",
                vuln_id="CVE-2024-9999",
            )
        ],
    )
    assert _rule_ids(findings) == ["VA001"]
    assert findings[0].severity is Severity.HIGH


def test_va001_orphan_risk_is_medium() -> None:
    findings = _run(
        [_component()],
        [
            _statement(
                status="affected",
                product_raw="pkg:npm/evil@1.0.0",
                product_purl="pkg:npm/evil@1.0.0",
                product_version="1.0.0",
            )
        ],
    )
    assert _rule_ids(findings) == ["VA001"]
    assert findings[0].severity is Severity.MEDIUM


def test_va002_contradiction() -> None:
    findings = _run(
        [_component()],
        [
            _statement(index=0, status="not_affected", justification="code_not_present"),
            _statement(index=1, status="affected"),
        ],
    )
    assert _rule_ids(findings) == ["VA002", "VA002"]


def test_va003_unjustified_not_affected() -> None:
    findings = _run(
        [_component()],
        [_statement(status="not_affected", justification=None)],
    )
    assert _rule_ids(findings) == ["VA003"]
    assert findings[0].severity is Severity.MEDIUM


def test_va004_expired_statement() -> None:
    findings = _run(
        [_component()],
        [_statement(status="affected", timestamp="2024-01-01T00:00:00Z")],
    )
    assert _rule_ids(findings) == ["VA004"]


def test_va005_invalid_status() -> None:
    findings = _run([_component()], [_statement(status="maybe")])
    assert _rule_ids(findings) == ["VA005"]
    assert findings[0].severity is Severity.HIGH


def test_va006_malformed_vulnerability_id() -> None:
    findings = _run([_component()], [_statement(vuln_id="")])
    assert _rule_ids(findings) == ["VA006"]


def test_va007_invalid_component_purl() -> None:
    findings = _run([_component(purl="pkg:npm", cpe=None)], [])
    assert _rule_ids(findings) == ["VA007"]
    assert findings[0].severity is Severity.HIGH


def test_va007_invalid_statement_purl() -> None:
    findings = _run(
        [_component()],
        [
            _statement(
                status="affected",
                product_purl="pkg:npm",
                product_raw="pkg:npm",
                product_version=None,
            )
        ],
    )
    assert "VA007" in _rule_ids(findings)


def test_va008_version_mismatch_clearing() -> None:
    findings = _run(
        [_component()],
        [
            _statement(
                status="not_affected",
                justification="code_not_present",
                product_purl="pkg:npm/lodash@4.17.20",
                product_raw="pkg:npm/lodash@4.17.20",
                product_version="4.17.20",
            )
        ],
    )
    assert _rule_ids(findings) == ["VA008"]
    assert findings[0].severity is Severity.HIGH


def test_va008_no_finding_when_version_matches() -> None:
    findings = _run([_component()], [_statement()])
    assert findings == []


def test_va009_duplicate_component() -> None:
    findings = _run([_component(index=0), _component(index=1)], [])
    assert _rule_ids(findings) == ["VA009"]


def test_va010_unversioned_component() -> None:
    findings = _run([_component(purl="pkg:npm/lodash", version=None)], [])
    assert _rule_ids(findings) == ["VA010"]


def test_va011_dangling_dependency() -> None:
    findings = _run(
        [_component()],
        [],
        known_refs={"root"},
        dependency_refs={"root": ["missing-component"]},
    )
    assert _rule_ids(findings) == ["VA011"]


def test_va012_missing_timestamp() -> None:
    findings = _run([_component()], [_statement(timestamp=None)])
    assert _rule_ids(findings) == ["VA012"]


def test_va013_invalid_cpe() -> None:
    findings = _run([_component(cpe="cpe:/a:acme:widget:1.0")], [])
    assert _rule_ids(findings) == ["VA013"]


def test_va014_unsupported_range() -> None:
    findings = _run(
        [_component()],
        [
            _statement(
                status="affected",
                product_ranges=("not-a-vers-expression",),
                product_version=None,
            )
        ],
    )
    assert _rule_ids(findings) == ["VA014"]


def test_cpe_identity_version_mismatch() -> None:
    cpe = "cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*"
    findings = _run(
        [_component(purl=None, name="openssl", version="3.0.0", cpe=cpe)],
        [
            _statement(
                status="not_affected",
                justification="fixed",
                product_purl=None,
                product_cpe="cpe:2.3:a:openssl:openssl:3.0.1:*:*:*:*:*:*:*",
                product_raw="cpe:2.3:a:openssl:openssl:3.0.1:*:*:*:*:*:*:*",
                product_version="3.0.1",
            )
        ],
    )
    assert _rule_ids(findings) == ["VA008"]


def test_findings_are_sorted_and_immutable_input() -> None:
    components = [_component(index=0), _component(index=1)]
    statements = [_statement(vuln_id="")]
    findings = _run(components, statements)
    assert findings == sorted(findings, key=Finding.sort_key)
    assert len(components) == 2
    assert len(statements) == 1
