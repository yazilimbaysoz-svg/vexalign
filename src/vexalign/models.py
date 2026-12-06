# vexalign — SBOM/VEX consistency oracle
# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Domain models shared across ingest, reconciliation and reporting."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    """Finding severity ordered from least to most severe."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

_SARIF_LEVEL: dict[Severity, str] = {
    Severity.INFO: "note",
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}


def sarif_level(severity: Severity) -> str:
    """Map a severity to a SARIF result level."""

    return _SARIF_LEVEL[severity]


STATUS_NOT_AFFECTED = "not_affected"
STATUS_AFFECTED = "affected"
STATUS_FIXED = "fixed"
STATUS_UNDER_INVESTIGATION = "under_investigation"

KNOWN_STATUSES: frozenset[str] = frozenset(
    {
        STATUS_NOT_AFFECTED,
        STATUS_AFFECTED,
        STATUS_FIXED,
        STATUS_UNDER_INVESTIGATION,
    }
)

# Statuses that can suppress a vulnerability (potential false "all clear").
CLEARING_STATUSES: frozenset[str] = frozenset({STATUS_NOT_AFFECTED, STATUS_FIXED})
# Statuses that keep a vulnerability visible as risk.
RISK_STATUSES: frozenset[str] = frozenset({STATUS_AFFECTED, STATUS_UNDER_INVESTIGATION})


@dataclass(frozen=True)
class Component:
    """A software component declared by an SBOM."""

    source: str
    index: int
    purl: str | None = None
    cpe: str | None = None
    name: str | None = None
    version: str | None = None
    bom_ref: str | None = None
    ecosystem: str | None = None


@dataclass(frozen=True)
class VexStatement:
    """A single normalized VEX statement about one product and one vulnerability."""

    source: str
    index: int
    vuln_id: str
    status: str
    product_raw: str
    product_purl: str | None = None
    product_cpe: str | None = None
    product_name: str | None = None
    product_version: str | None = None
    product_versions: tuple[str, ...] = ()
    product_ranges: tuple[str, ...] = ()
    justification: str | None = None
    action_statement: str | None = None
    timestamp: str | None = None


@dataclass
class SbomDocument:
    """Parsed SBOM document with flattened components and dependency edges."""

    path: str
    format: str
    components: list[Component] = field(default_factory=list)
    dependency_refs: dict[str, list[str]] = field(default_factory=dict)
    known_refs: set[str] = field(default_factory=set)


@dataclass
class VexDocument:
    """Parsed VEX document containing normalized statements."""

    path: str
    format: str
    statements: list[VexStatement] = field(default_factory=list)


@dataclass(frozen=True)
class Finding:
    """A rule violation emitted by the reconciliation engine."""

    rule_id: str
    severity: Severity
    message: str
    path: str
    component: str | None = None
    vuln_id: str | None = None
    index: int | None = None

    def sort_key(self) -> tuple[str, str, int, str]:
        return (
            self.rule_id,
            self.path,
            self.index if self.index is not None else -1,
            self.message,
        )
