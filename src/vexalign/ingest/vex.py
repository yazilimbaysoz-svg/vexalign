# vexalign — SBOM/VEX consistency oracle
# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""VEX ingest for OpenVEX 0.2.0, CSAF 2.0 and CycloneDX VEX.

All three dialects are normalized into a flat list of :class:`VexStatement`
objects. Product references retain their purl, CPE and/or name plus optional
version constraints so the reconciliation engine can decide whether a
statement actually applies to a component that appears in the SBOM.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..errors import InputError
from ..io_utils import load_json
from ..models import VexDocument, VexStatement
from ..purl import parse_purl


@dataclass(frozen=True)
class _Product:
    raw: str
    purl: str | None = None
    cpe: str | None = None
    name: str | None = None
    version: str | None = None
    versions: tuple[str, ...] = ()
    ranges: tuple[str, ...] = ()


_STATUS_ALIASES: dict[str, str] = {
    "not_affected": "not_affected",
    "notaffected": "not_affected",
    "known_not_affected": "not_affected",
    "false_positive": "not_affected",
    "affected": "affected",
    "known_affected": "affected",
    "first_affected": "affected",
    "last_affected": "affected",
    "exploitable": "affected",
    "fixed": "fixed",
    "first_fixed": "fixed",
    "recommended": "fixed",
    "resolved": "fixed",
    "resolved_with_pedigree": "fixed",
    "under_investigation": "under_investigation",
    "in_triage": "under_investigation",
}


def normalize_status(raw: Any) -> str:
    """Normalize a dialect-specific status into the canonical vocabulary."""

    text = str(raw or "").strip().lower().replace(" ", "_").replace("-", "_")
    return _STATUS_ALIASES.get(text, text)


def _clean(value: Any) -> str | None:
    if isinstance(value, str):
        stripped = value.strip()
        return stripped or None
    return None


def _product_from_value(value: Any) -> _Product:
    if isinstance(value, str):
        parsed = parse_purl(value)
        if parsed is not None:
            return _Product(raw=value, purl=value, version=parsed.version)
        if value.startswith("cpe:"):
            return _Product(raw=value, cpe=value)
        return _Product(raw=value, name=value)
    if not isinstance(value, dict):
        return _Product(raw="")
    raw_id = _clean(value.get("@id")) or _clean(value.get("id")) or ""
    identifiers = value.get("identifiers")
    if not isinstance(identifiers, dict):
        identifiers = {}
    purl = _clean(value.get("purl")) or _clean(identifiers.get("purl"))
    cpe = (
        _clean(value.get("cpe23"))
        or _clean(value.get("cpe"))
        or _clean(identifiers.get("cpe23"))
        or _clean(identifiers.get("cpe"))
    )
    parsed = parse_purl(raw_id)
    if purl is None and parsed is not None:
        purl = raw_id
    if cpe is None and raw_id.startswith("cpe:"):
        cpe = raw_id
    name = _clean(value.get("name"))
    version = _clean(value.get("version"))
    if version is None and parsed is not None:
        version = parsed.version
    return _Product(raw=raw_id, purl=purl, cpe=cpe, name=name, version=version)


def _vuln_id_from_openvex(vulnerability: Any) -> str:
    if isinstance(vulnerability, dict):
        return _clean(vulnerability.get("name")) or _clean(vulnerability.get("@id")) or ""
    return _clean(vulnerability) or ""


def _parse_openvex(path: str, data: dict[str, Any]) -> VexDocument:
    document = VexDocument(path=path, format="openvex")
    doc_timestamp = _clean(data.get("timestamp"))
    statements = data.get("statements")
    if not isinstance(statements, list):
        raise InputError(f"{path}: OpenVEX document missing 'statements' array")
    for statement in statements:
        if not isinstance(statement, dict):
            continue
        vuln_id = _vuln_id_from_openvex(statement.get("vulnerability"))
        status = normalize_status(statement.get("status"))
        justification = _clean(statement.get("justification"))
        action = _clean(statement.get("action_statement")) or _clean(
            statement.get("impact_statement")
        )
        timestamp = _clean(statement.get("timestamp")) or doc_timestamp
        products: list[Any] = []
        for key in ("products", "subcomponents"):
            entries = statement.get(key)
            if isinstance(entries, list):
                products.extend(entries)
        if not products:
            products.append(_Product(raw=""))
        for product_value in products:
            product = (
                product_value
                if isinstance(product_value, _Product)
                else _product_from_value(product_value)
            )
            document.statements.append(
                VexStatement(
                    source=path,
                    index=len(document.statements),
                    vuln_id=vuln_id,
                    status=status,
                    product_raw=product.raw,
                    product_purl=product.purl,
                    product_cpe=product.cpe,
                    product_name=product.name,
                    product_version=product.version,
                    product_versions=product.versions,
                    product_ranges=product.ranges,
                    justification=justification,
                    action_statement=action,
                    timestamp=timestamp,
                )
            )
    return document


def _csaf_vuln_id(vulnerability: dict[str, Any]) -> str:
    cve = _clean(vulnerability.get("cve"))
    if cve:
        return cve
    ids = vulnerability.get("ids")
    if isinstance(ids, list):
        for entry in ids:
            if isinstance(entry, dict):
                text = _clean(entry.get("text"))
                if text:
                    return text
    return _clean(vulnerability.get("title")) or ""


def _walk_csaf_branches(
    branches: Any,
    inherited_name: str | None,
    inherited_version: str | None,
    product_map: dict[str, _Product],
) -> None:
    if not isinstance(branches, list):
        return
    for branch in branches:
        if not isinstance(branch, dict):
            continue
        name = _clean(branch.get("name")) or inherited_name
        version = inherited_version
        if str(branch.get("category", "")) == "product_version":
            version = _clean(branch.get("name")) or inherited_version
        product = branch.get("product")
        if isinstance(product, dict):
            product_id = _clean(product.get("product_id"))
            if product_id:
                helper = product.get("product_identification_helper")
                if not isinstance(helper, dict):
                    helper = {}
                purl = _clean(helper.get("purl"))
                cpe = _clean(helper.get("cpe"))
                product_name = _clean(product.get("name")) or name
                purl_version = parse_purl(purl).version if parse_purl(purl) else None
                product_map[product_id] = _Product(
                    raw=product_id,
                    purl=purl,
                    cpe=cpe,
                    name=product_name,
                    version=version or purl_version,
                )
        _walk_csaf_branches(branch.get("branches"), name, version, product_map)


def _csaf_remediations(vulnerability: dict[str, Any]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    remediations = vulnerability.get("remediations")
    if not isinstance(remediations, list):
        return mapping
    for remediation in remediations:
        if not isinstance(remediation, dict):
            continue
        details = _clean(remediation.get("details"))
        if not details:
            continue
        product_ids = remediation.get("product_ids")
        if isinstance(product_ids, list):
            for product_id in product_ids:
                if isinstance(product_id, str):
                    mapping.setdefault(product_id, details)
    return mapping


def _parse_csaf(path: str, data: dict[str, Any]) -> VexDocument:
    document = VexDocument(path=path, format="csaf")
    tracking = data.get("document", {}).get("tracking", {})
    doc_timestamp = _clean(tracking.get("current_release_date")) if isinstance(
        tracking, dict
    ) else None
    product_map: dict[str, _Product] = {}
    product_tree = data.get("product_tree")
    if isinstance(product_tree, dict):
        _walk_csaf_branches(product_tree.get("branches"), None, None, product_map)
    vulnerabilities = data.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise InputError(f"{path}: CSAF document missing 'vulnerabilities' array")
    for vulnerability in vulnerabilities:
        if not isinstance(vulnerability, dict):
            continue
        vuln_id = _csaf_vuln_id(vulnerability)
        remediation = _csaf_remediations(vulnerability)
        product_status = vulnerability.get("product_status")
        if not isinstance(product_status, dict):
            continue
        for raw_status, product_ids in product_status.items():
            if not isinstance(product_ids, list):
                continue
            status = normalize_status(raw_status)
            for product_id in product_ids:
                if not isinstance(product_id, str):
                    continue
                product = product_map.get(product_id, _Product(raw=product_id))
                document.statements.append(
                    VexStatement(
                        source=path,
                        index=len(document.statements),
                        vuln_id=vuln_id,
                        status=status,
                        product_raw=product.raw or product_id,
                        product_purl=product.purl,
                        product_cpe=product.cpe,
                        product_name=product.name,
                        product_version=product.version,
                        product_versions=product.versions,
                        product_ranges=product.ranges,
                        justification=None,
                        action_statement=remediation.get(product_id),
                        timestamp=doc_timestamp,
                    )
                )
    return document


def _parse_cyclonedx_vex(path: str, data: dict[str, Any]) -> VexDocument:
    document = VexDocument(path=path, format="cyclonedx-vex")
    metadata = data.get("metadata")
    doc_timestamp = _clean(metadata.get("timestamp")) if isinstance(metadata, dict) else None
    components: dict[str, dict[str, Any]] = {}
    pending: list[dict[str, Any]] = []
    roots = data.get("components")
    if isinstance(roots, list):
        pending.extend(item for item in roots if isinstance(item, dict))
    while pending:
        item = pending.pop()
        bom_ref = _clean(item.get("bom-ref"))
        if bom_ref:
            components[bom_ref] = item
        children = item.get("components")
        if isinstance(children, list):
            pending.extend(child for child in children if isinstance(child, dict))
    vulnerabilities = data.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise InputError(f"{path}: CycloneDX document missing 'vulnerabilities' array")
    for vulnerability in vulnerabilities:
        if not isinstance(vulnerability, dict):
            continue
        vuln_id = _clean(vulnerability.get("id")) or ""
        analysis = vulnerability.get("analysis")
        if not isinstance(analysis, dict):
            analysis = {}
        status = normalize_status(analysis.get("state"))
        justification = _clean(analysis.get("justification"))
        action = _clean(analysis.get("detail")) or _clean(vulnerability.get("recommendation"))
        timestamp = (
            _clean(vulnerability.get("updated"))
            or _clean(vulnerability.get("published"))
            or doc_timestamp
        )
        affects = vulnerability.get("affects")
        if not isinstance(affects, list):
            affects = []
        for affect in affects:
            if not isinstance(affect, dict):
                continue
            ref = _clean(affect.get("ref")) or ""
            component = components.get(ref, {})
            exact_versions: list[str] = []
            ranges: list[str] = []
            entries = affect.get("versions")
            if isinstance(entries, list):
                for entry in entries:
                    if not isinstance(entry, dict):
                        continue
                    version_value = _clean(entry.get("version"))
                    range_value = _clean(entry.get("range"))
                    if version_value:
                        exact_versions.append(version_value)
                    if range_value:
                        ranges.append(range_value)
            component_version = _clean(component.get("version"))
            fallback_version = component_version if not exact_versions and not ranges else None
            document.statements.append(
                VexStatement(
                    source=path,
                    index=len(document.statements),
                    vuln_id=vuln_id,
                    status=status,
                    product_raw=ref,
                    product_purl=_clean(component.get("purl")),
                    product_cpe=_clean(component.get("cpe")),
                    product_name=_clean(component.get("name")),
                    product_version=fallback_version,
                    product_versions=tuple(exact_versions),
                    product_ranges=tuple(ranges),
                    justification=justification,
                    action_statement=action,
                    timestamp=timestamp,
                )
            )
    return document


def load_vex(path: str) -> VexDocument:
    """Load and normalize a VEX document from disk."""

    data = load_json(path)
    if not isinstance(data, dict):
        raise InputError(f"{path}: VEX root must be a JSON object")
    context = data.get("@context")
    if isinstance(context, str) and "openvex" in context.lower():
        return _parse_openvex(path, data)
    if "statements" in data and "product_tree" not in data:
        return _parse_openvex(path, data)
    if "product_tree" in data or "document" in data:
        return _parse_csaf(path, data)
    if str(data.get("bomFormat", "")).lower() == "cyclonedx" and "vulnerabilities" in data:
        return _parse_cyclonedx_vex(path, data)
    raise InputError(
        f"{path}: unsupported VEX format (expected OpenVEX, CSAF 2.0 or CycloneDX VEX)"
    )
