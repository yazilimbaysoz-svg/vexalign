# vexalign — SBOM/VEX consistency oracle
# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Tests for SBOM ingest."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from vexalign.errors import InputError
from vexalign.ingest import load_sbom


def test_load_cyclonedx_with_nested_components(write_json: Callable[[str, object], str]) -> None:
    payload = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {
            "component": {
                "bom-ref": "root",
                "name": "app",
                "version": "1.0.0",
                "purl": "pkg:generic/app@1.0.0",
            }
        },
        "components": [
            {
                "bom-ref": "pkg:npm/lodash@4.17.21",
                "type": "library",
                "name": "lodash",
                "version": "4.17.21",
                "purl": "pkg:npm/lodash@4.17.21",
                "components": [
                    {
                        "bom-ref": "pkg:npm/inner@1.0.0",
                        "name": "inner",
                        "version": "1.0.0",
                        "purl": "pkg:npm/inner@1.0.0",
                    }
                ],
            }
        ],
        "dependencies": [
            {"ref": "root", "dependsOn": ["pkg:npm/lodash@4.17.21"]},
            {"ref": "pkg:npm/lodash@4.17.21", "dependsOn": ["pkg:npm/missing@1.0.0"]},
        ],
    }
    document = load_sbom(write_json("bom.json", payload))
    assert document.format == "cyclonedx"
    assert len(document.components) == 3
    purls = {component.purl for component in document.components}
    assert "pkg:npm/inner@1.0.0" in purls
    assert document.known_refs == {"root", "pkg:npm/lodash@4.17.21", "pkg:npm/inner@1.0.0"}
    ecosystems = {component.ecosystem for component in document.components}
    assert ecosystems == {"generic", "npm"}
    assert "pkg:npm/missing@1.0.0" in document.dependency_refs["pkg:npm/lodash@4.17.21"]


def test_load_spdx_packages(write_json: Callable[[str, object], str]) -> None:
    payload = {
        "spdxVersion": "SPDX-2.3",
        "packages": [
            {
                "SPDXID": "SPDXRef-Root",
                "name": "app",
                "versionInfo": "2.0.0",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:pypi/app@2.0.0",
                    }
                ],
            },
            {
                "SPDXID": "SPDXRef-Cpe",
                "name": "openssl",
                "versionInfo": "3.0.0",
                "externalRefs": [
                    {
                        "referenceCategory": "SECURITY",
                        "referenceType": "cpe23Type",
                        "referenceLocator": "cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*",
                    }
                ],
            },
        ],
        "relationships": [
            {
                "spdxElementId": "SPDXRef-Root",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": "SPDXRef-Cpe",
            }
        ],
    }
    document = load_sbom(write_json("spdx.json", payload))
    assert document.format == "spdx"
    assert len(document.components) == 2
    assert document.components[0].purl == "pkg:pypi/app@2.0.0"
    assert document.components[1].cpe.startswith("cpe:2.3:a:openssl")
    assert document.dependency_refs["SPDXRef-Root"] == ["SPDXRef-Cpe"]


def test_reject_unsupported_sbom(write_json: Callable[[str, object], str]) -> None:
    path = write_json("bom.json", {"hello": "world"})
    with pytest.raises(InputError):
        load_sbom(path)


def test_reject_spdx3(write_json: Callable[[str, object], str]) -> None:
    path = write_json("spdx3.json", {"spdxVersion": "SPDX-3.0", "packages": []})
    with pytest.raises(InputError):
        load_sbom(path)


def test_reject_invalid_json(tmp_path) -> None:
    target = tmp_path / "broken.json"
    target.write_text("{not json", encoding="utf-8")
    with pytest.raises(InputError):
        load_sbom(str(target))


def test_reject_missing_file(tmp_path) -> None:
    with pytest.raises(InputError):
        load_sbom(str(tmp_path / "absent.json"))
