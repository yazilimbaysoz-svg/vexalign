# vexalign — SBOM/VEX consistency oracle
# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Deterministic reconciliation engine.

The engine cross-checks normalized VEX statements against normalized SBOM
components. It never executes network calls and never mutates its inputs, which
makes the emitted findings reproducible in CI.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from .models import (
    CLEARING_STATUSES,
    KNOWN_STATUSES,
    RISK_STATUSES,
    Component,
    Finding,
    SbomDocument,
    Severity,
    VexDocument,
    VexStatement,
)
from .purl import (
    VersionRange,
    compare_versions,
    cpe_base_key,
    normalize_name,
    parse_cpe,
    parse_purl,
    purl_base_key,
)
from .rules import RULES


@dataclass(frozen=True)
class ScanConfig:
    """Configuration that influences deterministic decisions."""

    max_age_days: int = 365
    as_of: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


def _parse_timestamp(text: str | None) -> datetime | None:
    if not text:
        return None
    candidate = text.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _component_full_key(component: Component) -> str | None:
    if component.purl:
        parsed = parse_purl(component.purl)
        if parsed is not None:
            return parsed.full_key()
    if component.cpe:
        cpe = parse_cpe(component.cpe)
        if cpe is not None:
            return cpe.canonical().lower()
    name = normalize_name(component.name)
    if name is None:
        return None
    version = (component.version or "").strip().lower()
    return f"name:{name}@{version}"


def _component_identity(component: Component) -> str | None:
    if component.purl:
        base = purl_base_key(component.purl)
        if base is not None:
            return base
    if component.cpe:
        base = cpe_base_key(component.cpe)
        if base is not None:
            return base
    name = normalize_name(component.name)
    if name is not None:
        return f"name:{name}"
    return None


def _statement_identity(statement: VexStatement) -> str | None:
    if statement.product_purl:
        base = purl_base_key(statement.product_purl)
        if base is not None:
            return base
    if statement.product_cpe:
        base = cpe_base_key(statement.product_cpe)
        if base is not None:
            return base
    name = normalize_name(statement.product_name)
    if name is not None:
        return f"name:{name}"
    for raw in (statement.product_raw,):
        if not raw:
            continue
        base = purl_base_key(raw) or cpe_base_key(raw)
        if base is not None:
            return base
        fallback = normalize_name(raw)
        if fallback is not None:
            return f"name:{fallback}"
    return None


def _evaluable_constraint(statement: VexStatement) -> bool:
    if statement.product_version or statement.product_versions:
        return True
    return any(VersionRange.parse(raw) is not None for raw in statement.product_ranges)


def _statement_version_signature(statement: VexStatement) -> str:
    if statement.product_version:
        return f"v={statement.product_version.strip().lower()}"
    if statement.product_versions:
        return "v=" + ",".join(sorted(v.lower() for v in statement.product_versions))
    if statement.product_ranges:
        return "r=" + ",".join(sorted(statement.product_ranges))
    return "*"


def _constraint_matches(statement: VexStatement, version: str | None) -> bool:
    if version is None:
        return False
    if statement.product_version and compare_versions(version, statement.product_version) == 0:
        return True
    for exact in statement.product_versions:
        if compare_versions(version, exact) == 0:
            return True
    for raw in statement.product_ranges:
        version_range = VersionRange.parse(raw)
        if version_range is None:
            continue
        if version_range.contains(version) is True:
            return True
    return False


def _describe_constraints(statement: VexStatement) -> str:
    parts: list[str] = []
    if statement.product_version:
        parts.append(f"={statement.product_version}")
    parts.extend(f"={value}" for value in statement.product_versions)
    parts.extend(statement.product_ranges)
    return ", ".join(parts) if parts else "*"


class _Collector:
    def __init__(self) -> None:
        self.findings: list[Finding] = []

    def add(
        self,
        rule_id: str,
        message: str,
        path: str,
        *,
        severity: Severity | None = None,
        component: str | None = None,
        vuln_id: str | None = None,
        index: int | None = None,
    ) -> None:
        rule = RULES[rule_id]
        self.findings.append(
            Finding(
                rule_id=rule_id,
                severity=severity or rule.severity,
                message=message,
                path=path,
                component=component,
                vuln_id=vuln_id,
                index=index,
            )
        )


def _check_sbom(document: SbomDocument, collector: _Collector) -> None:
    seen: dict[str, list[Component]] = {}
    for component in document.components:
        if component.purl and parse_purl(component.purl) is None:
            collector.add(
                "VA007",
                f"Invalid purl on component {component.name or component.bom_ref or '?'}: "
                f"{component.purl}",
                document.path,
                component=component.bom_ref or component.name,
                index=component.index,
            )
        if component.cpe and parse_cpe(component.cpe) is None:
            collector.add(
                "VA013",
                f"Invalid CPE 2.3 identifier on component "
                f"{component.name or component.bom_ref or '?'}: {component.cpe}",
                document.path,
                component=component.bom_ref or component.name,
                index=component.index,
            )
        if not component.version and (component.purl or component.name):
            collector.add(
                "VA010",
                f"Component has no version: {component.purl or component.name}",
                document.path,
                component=component.bom_ref or component.name,
                index=component.index,
            )
        full_key = _component_full_key(component)
        if full_key is not None:
            seen.setdefault(full_key, []).append(component)
    for key, occurrences in seen.items():
        if len(occurrences) > 1:
            for component in occurrences[1:]:
                collector.add(
                    "VA009",
                    f"Duplicate SBOM component identity ({len(occurrences)} occurrences): {key}",
                    document.path,
                    component=component.bom_ref or component.name,
                    index=component.index,
                )
    for source_ref, targets in document.dependency_refs.items():
        for target in targets:
            if target not in document.known_refs:
                collector.add(
                    "VA011",
                    f"Dependency edge {source_ref} -> {target} references an unknown component",
                    document.path,
                )


def _check_statement(
    statement: VexStatement,
    components_by_identity: dict[str, list[Component]],
    config: ScanConfig,
    collector: _Collector,
) -> None:
    raw_status = statement.status
    if raw_status not in KNOWN_STATUSES:
        collector.add(
            "VA005",
            f"Unrecognized VEX status '{raw_status}' for {statement.vuln_id or '?'}",
            statement.source,
            vuln_id=statement.vuln_id or None,
            index=statement.index,
        )
    if not statement.vuln_id or len(statement.vuln_id.strip()) < 4:
        collector.add(
            "VA006",
            f"Missing or malformed vulnerability identifier '{statement.vuln_id}'",
            statement.source,
            index=statement.index,
        )
    if raw_status == "not_affected" and not statement.justification:
        collector.add(
            "VA003",
            f"not_affected statement for {statement.vuln_id or '?'} has no justification",
            statement.source,
            vuln_id=statement.vuln_id or None,
            index=statement.index,
        )
    timestamp = _parse_timestamp(statement.timestamp)
    if timestamp is None:
        collector.add(
            "VA012",
            f"Missing or unparseable timestamp for {statement.vuln_id or '?'}",
            statement.source,
            vuln_id=statement.vuln_id or None,
            index=statement.index,
        )
    elif config.max_age_days >= 0:
        oldest = config.as_of - timedelta(days=config.max_age_days)
        if timestamp < oldest:
            age_days = (config.as_of - timestamp).days
            collector.add(
                "VA004",
                f"Statement for {statement.vuln_id or '?'} is {age_days} days old "
                f"(limit {config.max_age_days})",
                statement.source,
                vuln_id=statement.vuln_id or None,
                index=statement.index,
            )
    if statement.product_purl and parse_purl(statement.product_purl) is None:
        collector.add(
            "VA007",
            f"Invalid purl in VEX product reference: {statement.product_purl}",
            statement.source,
            vuln_id=statement.vuln_id or None,
            index=statement.index,
        )
    if statement.product_cpe and parse_cpe(statement.product_cpe) is None:
        collector.add(
            "VA013",
            f"Invalid CPE 2.3 identifier in VEX product reference: {statement.product_cpe}",
            statement.source,
            vuln_id=statement.vuln_id or None,
            index=statement.index,
        )
    for raw_range in statement.product_ranges:
        if VersionRange.parse(raw_range) is None:
            collector.add(
                "VA014",
                f"Unsupported VEX version-range expression: {raw_range}",
                statement.source,
                vuln_id=statement.vuln_id or None,
                index=statement.index,
            )

    clearing = raw_status in CLEARING_STATUSES
    identity = _statement_identity(statement)
    display = statement.product_raw or identity or "?"
    if identity is None:
        collector.add(
            "VA001",
            f"VEX statement for {statement.vuln_id or '?'} has no resolvable product reference",
            statement.source,
            severity=Severity.HIGH if clearing else Severity.MEDIUM,
            vuln_id=statement.vuln_id or None,
            index=statement.index,
        )
        return
    candidates = components_by_identity.get(identity, [])
    if not candidates:
        collector.add(
            "VA001",
            f"VEX product {display} ({statement.vuln_id or '?'}) is not present in any SBOM",
            statement.source,
            severity=Severity.HIGH if clearing else Severity.MEDIUM,
            component=display,
            vuln_id=statement.vuln_id or None,
            index=statement.index,
        )
        return
    if not _evaluable_constraint(statement):
        return
    if not any(_constraint_matches(statement, candidate.version) for candidate in candidates):
        available = sorted(
            {candidate.version for candidate in candidates if candidate.version}
        )
        available_text = ", ".join(available) if available else "no version"
        collector.add(
            "VA008",
            f"VEX targets {display} version(s) {_describe_constraints(statement)} but the "
            f"SBOM has {available_text}",
            statement.source,
            severity=Severity.HIGH if clearing else Severity.MEDIUM,
            component=display,
            vuln_id=statement.vuln_id or None,
            index=statement.index,
        )


def _check_contradictions(statements: list[VexStatement], collector: _Collector) -> None:
    groups: dict[tuple[str, str, str], list[VexStatement]] = {}
    for statement in statements:
        identity = _statement_identity(statement) or f"raw:{statement.product_raw.lower()}"
        key = (identity, _statement_version_signature(statement), statement.vuln_id.lower())
        groups.setdefault(key, []).append(statement)
    for (identity, _signature, _vuln), members in groups.items():
        statuses = {member.status for member in members}
        if not (statuses & CLEARING_STATUSES) or not (statuses & RISK_STATUSES):
            continue
        ordered = ", ".join(sorted(statuses))
        for member in members:
            collector.add(
                "VA002",
                f"Conflicting VEX statuses for {member.vuln_id or '?'} on {identity}: {ordered}",
                member.source,
                vuln_id=member.vuln_id or None,
                index=member.index,
            )


def reconcile(
    sbom_documents: list[SbomDocument],
    vex_documents: list[VexDocument],
    config: ScanConfig | None = None,
) -> list[Finding]:
    """Reconcile SBOM documents with VEX documents and return sorted findings."""

    settings = config or ScanConfig()
    collector = _Collector()
    components_by_identity: dict[str, list[Component]] = {}
    all_statements: list[VexStatement] = []
    for sbom in sbom_documents:
        _check_sbom(sbom, collector)
        for component in sbom.components:
            identity = _component_identity(component)
            if identity is not None:
                components_by_identity.setdefault(identity, []).append(component)
    for vex in vex_documents:
        all_statements.extend(vex.statements)
    for statement in all_statements:
        _check_statement(statement, components_by_identity, settings, collector)
    _check_contradictions(all_statements, collector)
    return sorted(collector.findings, key=Finding.sort_key)
