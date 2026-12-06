# vexalign — SBOM/VEX consistency oracle
# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""SBOM ingest for CycloneDX 1.4-1.6 and SPDX 2.3 JSON.

Both formats are flattened into a single component table so that the
reconciliation engine can treat them uniformly. Nested CycloneDX assemblies
are walked recursively. SPDX 3.x uses a graph-based model that is out of scope
for this release and is rejected with an explicit error rather than parsed
incorrectly.
"""

from __future__ import annotations

from typing import Any

from ..errors import InputError
from ..io_utils import load_json
from ..models import Component, SbomDocument
from ..purl import parse_purl


def _purl_ecosystem(purl: str | None) -> str | None:
    parsed = parse_purl(purl)
    return parsed.type if parsed is not None else None


def _flatten_cyclonedx(
    items: Any,
    source: str,
    out: list[Component],
) -> None:
    if not isinstance(items, list):
        return
    for item in items:
        if not isinstance(item, dict):
            continue
        purl = item.get("purl")
        out.append(
            Component(
                source=source,
                index=len(out),
                purl=purl if isinstance(purl, str) else None,
                cpe=item.get("cpe") if isinstance(item.get("cpe"), str) else None,
                name=item.get("name") if isinstance(item.get("name"), str) else None,
                version=item.get("version") if isinstance(item.get("version"), str) else None,
                bom_ref=item.get("bom-ref") if isinstance(item.get("bom-ref"), str) else None,
                ecosystem=_purl_ecosystem(purl if isinstance(purl, str) else None),
            )
        )
        _flatten_cyclonedx(item.get("components"), source, out)


def _parse_cyclonedx(path: str, data: dict[str, Any]) -> SbomDocument:
    document = SbomDocument(path=path, format="cyclonedx")
    metadata = data.get("metadata")
    if isinstance(metadata, dict):
        root = metadata.get("component")
        if isinstance(root, dict):
            _flatten_cyclonedx([root], path, document.components)
    _flatten_cyclonedx(data.get("components"), path, document.components)
    for component in document.components:
        if component.bom_ref:
            document.known_refs.add(component.bom_ref)
    dependencies = data.get("dependencies")
    if isinstance(dependencies, list):
        for entry in dependencies:
            if not isinstance(entry, dict):
                continue
            ref = entry.get("ref")
            if not isinstance(ref, str):
                continue
            targets = entry.get("dependsOn")
            if isinstance(targets, list):
                document.dependency_refs[ref] = [t for t in targets if isinstance(t, str)]
    return document


def _parse_spdx(path: str, data: dict[str, Any]) -> SbomDocument:
    version = str(data.get("spdxVersion", ""))
    document = SbomDocument(path=path, format="spdx")
    packages = data.get("packages")
    if isinstance(packages, list):
        for package in packages:
            if not isinstance(package, dict):
                continue
            purl: str | None = None
            cpe: str | None = None
            external_refs = package.get("externalRefs")
            if isinstance(external_refs, list):
                for reference in external_refs:
                    if not isinstance(reference, dict):
                        continue
                    locator = reference.get("referenceLocator")
                    ref_type = str(reference.get("referenceType", "")).lower()
                    if not isinstance(locator, str):
                        continue
                    if ref_type == "purl" and purl is None:
                        purl = locator
                    elif ref_type in {"cpe23type", "cpe22type"} and cpe is None:
                        cpe = locator
            spdx_id = package.get("SPDXID")
            document.components.append(
                Component(
                    source=path,
                    index=len(document.components),
                    purl=purl,
                    cpe=cpe,
                    name=package.get("name") if isinstance(package.get("name"), str) else None,
                    version=(
                        package.get("versionInfo")
                        if isinstance(package.get("versionInfo"), str)
                        else None
                    ),
                    bom_ref=spdx_id if isinstance(spdx_id, str) else None,
                    ecosystem=_purl_ecosystem(purl),
                )
            )
            if isinstance(spdx_id, str):
                document.known_refs.add(spdx_id)
    relationships = data.get("relationships")
    if isinstance(relationships, list):
        for relationship in relationships:
            if not isinstance(relationship, dict):
                continue
            relation = str(relationship.get("relationshipType", "")).upper()
            if relation not in {"DEPENDS_ON", "CONTAINS", "DYNAMIC_LINK", "STATIC_LINK"}:
                continue
            source_id = relationship.get("spdxElementId")
            target_id = relationship.get("relatedSpdxElement")
            if isinstance(source_id, str) and isinstance(target_id, str):
                document.dependency_refs.setdefault(source_id, []).append(target_id)
    if version.startswith("SPDX-3"):
        raise InputError(
            f"{path}: SPDX 3.x graph documents are not supported; export SPDX 2.3 JSON instead"
        )
    return document


def load_sbom(path: str) -> SbomDocument:
    """Load and normalize an SBOM document from disk."""

    data = load_json(path)
    if not isinstance(data, dict):
        raise InputError(f"{path}: SBOM root must be a JSON object")
    bom_format = str(data.get("bomFormat", "")).lower()
    if bom_format == "cyclonedx":
        return _parse_cyclonedx(path, data)
    if "spdxVersion" in data:
        return _parse_spdx(path, data)
    raise InputError(
        f"{path}: unsupported SBOM format (expected CycloneDX or SPDX 2.3 JSON)"
    )
