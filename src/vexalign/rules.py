# vexalign — SBOM/VEX consistency oracle
# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Rule catalogue: stable identifiers, titles, descriptions and severities."""

from __future__ import annotations

from dataclasses import dataclass

from .models import Severity


@dataclass(frozen=True)
class Rule:
    """Metadata for a single diagnostic rule."""

    id: str
    title: str
    description: str
    severity: Severity
    tags: tuple[str, ...] = ()


RULES: dict[str, Rule] = {
    "VA001": Rule(
        id="VA001",
        title="VEX product is absent from every supplied SBOM",
        description=(
            "A VEX statement targets a product that does not appear in any SBOM. "
            "A clearing statement (not_affected/fixed) for an unlisted product can "
            "mask a real, present dependency and produce a false all-clear."
        ),
        severity=Severity.HIGH,
        tags=("supply-chain", "vex", "coverage"),
    ),
    "VA002": Rule(
        id="VA002",
        title="Contradictory VEX statuses for the same product and vulnerability",
        description=(
            "The same product/version and vulnerability are declared both as cleared "
            "(not_affected/fixed) and as risk (affected/under_investigation) across the "
            "supplied VEX documents. Automation can silently pick the wrong outcome."
        ),
        severity=Severity.HIGH,
        tags=("supply-chain", "vex", "consistency"),
    ),
    "VA003": Rule(
        id="VA003",
        title="not_affected statement lacks a justification",
        description=(
            "A not_affected VEX statement omits the justification required to make the "
            "clearing decision auditable and reproducible."
        ),
        severity=Severity.MEDIUM,
        tags=("supply-chain", "vex", "audit"),
    ),
    "VA004": Rule(
        id="VA004",
        title="VEX statement is older than the configured freshness window",
        description=(
            "The statement timestamp is older than --max-age-days. Stale exploitability "
            "claims are a common source of incorrect risk sign-off."
        ),
        severity=Severity.MEDIUM,
        tags=("supply-chain", "vex", "freshness"),
    ),
    "VA005": Rule(
        id="VA005",
        title="VEX statement uses an unrecognized status",
        description=(
            "The status is outside the canonical VEX vocabulary, so its meaning for CI "
            "gating is ambiguous."
        ),
        severity=Severity.HIGH,
        tags=("supply-chain", "vex", "schema"),
    ),
    "VA006": Rule(
        id="VA006",
        title="VEX statement has a missing or malformed vulnerability identifier",
        description=(
            "The vulnerability identifier is empty or implausibly short, which prevents "
            "stable correlation with advisory data."
        ),
        severity=Severity.LOW,
        tags=("supply-chain", "vex", "schema"),
    ),
    "VA007": Rule(
        id="VA007",
        title="Package URL is syntactically invalid",
        description=(
            "A purl could not be parsed. Invalid identifiers break downstream matching "
            "between SBOM components and VEX products."
        ),
        severity=Severity.HIGH,
        tags=("supply-chain", "purl", "schema"),
    ),
    "VA008": Rule(
        id="VA008",
        title="VEX version constraint does not match any SBOM component version",
        description=(
            "A version-scoped VEX statement does not cover the version present in the SBOM. "
            "Applying a not_affected/fixed verdict to a different version can suppress a "
            "vulnerability that is actually present."
        ),
        severity=Severity.HIGH,
        tags=("supply-chain", "vex", "versioning"),
    ),
    "VA009": Rule(
        id="VA009",
        title="Duplicate SBOM component identity",
        description=(
            "The same component identity appears more than once in the SBOM, which makes "
            "ownership and vulnerability attribution ambiguous."
        ),
        severity=Severity.LOW,
        tags=("supply-chain", "sbom", "quality"),
    ),
    "VA010": Rule(
        id="VA010",
        title="SBOM component has no version",
        description=(
            "A component cannot be matched to version-scoped advisories or VEX statements "
            "without a version."
        ),
        severity=Severity.MEDIUM,
        tags=("supply-chain", "sbom", "quality"),
    ),
    "VA011": Rule(
        id="VA011",
        title="SBOM dependency edge references an unknown component",
        description=(
            "A dependency edge points at a component that is not defined in the document, "
            "leaving a hole in the dependency graph used for reachability."
        ),
        severity=Severity.MEDIUM,
        tags=("supply-chain", "sbom", "graph"),
    ),
    "VA012": Rule(
        id="VA012",
        title="VEX statement has a missing or unparseable timestamp",
        description=(
            "Without a valid timestamp a statement cannot be evaluated for freshness or "
            "audit ordering."
        ),
        severity=Severity.LOW,
        tags=("supply-chain", "vex", "freshness"),
    ),
    "VA013": Rule(
        id="VA013",
        title="CPE 2.3 identifier is syntactically invalid",
        description=(
            "A CPE identifier could not be parsed as the 13-field CPE 2.3.0 form, which "
            "breaks vendor/product matching."
        ),
        severity=Severity.MEDIUM,
        tags=("supply-chain", "cpe", "schema"),
    ),
    "VA014": Rule(
        id="VA014",
        title="VEX version-range expression is unsupported or invalid",
        description=(
            "A vers: expression could not be parsed. The statement is not silently treated "
            "as matching; the limitation is surfaced instead."
        ),
        severity=Severity.LOW,
        tags=("supply-chain", "vex", "versioning"),
    ),
}
