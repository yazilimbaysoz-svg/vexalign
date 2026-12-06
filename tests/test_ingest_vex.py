# vexalign — SBOM/VEX consistency oracle
# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Tests for VEX ingest across OpenVEX, CSAF and CycloneDX dialects."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from vexalign.errors import InputError
from vexalign.ingest import load_vex


def test_load_openvex(write_json: Callable[[str, object], str]) -> None:
    payload = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.test/vex/1",
        "timestamp": "2026-11-01T00:00:00Z",
        "statements": [
            {
                "vulnerability": {"name": "CVE-2024-0001"},
                "products": [
                    "pkg:npm/lodash@4.17.20",
                    {"@id": "pkg:npm/left-pad@1.3.0"},
                ],
                "status": "not_affected",
                "justification": "vulnerable_code_not_present",
            },
            {
                "vulnerability": {"@id": "CVE-2024-0002"},
                "products": [
                    {
                        "@id": "product-x",
                        "identifiers": {
                            "purl": "pkg:pypi/requests@2.31.0",
                            "cpe23": "cpe:2.3:a:python:requests:2.31.0:*:*:*:*:*:*:*",
                        },
                    }
                ],
                "status": "Affected",
                "action_statement": "Upgrade to 2.32.0",
            },
            {
                "vulnerability": {"name": "CVE-2024-0003"},
                "subcomponents": ["pkg:npm/inner@1.0.0"],
                "status": "under_investigation",
            },
        ],
    }
    document = load_vex(write_json("openvex.json", payload))
    assert document.format == "openvex"
    statements = document.statements
    assert len(statements) == 4
    first = statements[0]
    assert first.status == "not_affected"
    assert first.product_purl == "pkg:npm/lodash@4.17.20"
    assert first.product_version == "4.17.20"
    assert first.justification == "vulnerable_code_not_present"
    assert first.timestamp == "2026-11-01T00:00:00Z"
    identifiers = statements[2]
    assert identifiers.product_purl == "pkg:pypi/requests@2.31.0"
    assert identifiers.product_cpe.startswith("cpe:2.3:a:python:requests")
    assert identifiers.status == "affected"
    assert statements[3].product_purl == "pkg:npm/inner@1.0.0"
    assert statements[3].status == "under_investigation"


def test_load_csaf(write_json: Callable[[str, object], str]) -> None:
    payload = {
        "document": {"tracking": {"current_release_date": "2026-11-02T00:00:00Z"}},
        "product_tree": {
            "branches": [
                {
                    "category": "vendor",
                    "name": "Acme",
                    "branches": [
                        {
                            "category": "product_name",
                            "name": "Widget",
                            "branches": [
                                {
                                    "category": "product_version",
                                    "name": "1.2.0",
                                    "product": {
                                        "product_id": "P1",
                                        "name": "Widget 1.2.0",
                                        "product_identification_helper": {
                                            "purl": "pkg:npm/widget@1.2.0",
                                            "cpe": (
                                                "cpe:2.3:a:acme:widget:1.2.0:*:*:*:*:*:*:*"
                                            ),
                                        },
                                    },
                                }
                            ],
                        }
                    ],
                }
            ]
        },
        "vulnerabilities": [
            {
                "cve": "CVE-2024-1000",
                "product_status": {"known_not_affected": ["P1"], "fixed": ["P1"]},
                "remediations": [
                    {
                        "product_ids": ["P1"],
                        "details": "Upgrade to 1.3.0",
                        "category": "vendor_fix",
                    }
                ],
            }
        ],
    }
    document = load_vex(write_json("csaf.json", payload))
    assert document.format == "csaf"
    assert len(document.statements) == 2
    statuses = {statement.status for statement in document.statements}
    assert statuses == {"not_affected", "fixed"}
    sample = document.statements[0]
    assert sample.product_version == "1.2.0"
    assert sample.product_purl == "pkg:npm/widget@1.2.0"
    assert sample.action_statement == "Upgrade to 1.3.0"
    assert sample.timestamp == "2026-11-02T00:00:00Z"


def test_load_cyclonedx_vex(write_json: Callable[[str, object], str]) -> None:
    payload = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"timestamp": "2026-11-03T00:00:00Z"},
        "components": [
            {
                "bom-ref": "pkg:npm/lodash@4.17.21",
                "name": "lodash",
                "version": "4.17.21",
                "purl": "pkg:npm/lodash@4.17.21",
            }
        ],
        "vulnerabilities": [
            {
                "id": "CVE-2024-2000",
                "analysis": {
                    "state": "not_affected",
                    "justification": "code_not_reachable",
                },
                "affects": [
                    {
                        "ref": "pkg:npm/lodash@4.17.21",
                        "versions": [
                            {"version": "4.17.21"},
                            {"range": "vers:npm/>=4.0.0|<5.0.0"},
                        ],
                    }
                ],
            }
        ],
    }
    document = load_vex(write_json("cdx-vex.json", payload))
    assert document.format == "cyclonedx-vex"
    assert len(document.statements) == 1
    statement = document.statements[0]
    assert statement.vuln_id == "CVE-2024-2000"
    assert statement.status == "not_affected"
    assert statement.product_purl == "pkg:npm/lodash@4.17.21"
    assert statement.product_versions == ("4.17.21",)
    assert statement.product_ranges == ("vers:npm/>=4.0.0|<5.0.0",)
    assert statement.timestamp == "2026-11-03T00:00:00Z"


def test_reject_unsupported_vex(write_json: Callable[[str, object], str]) -> None:
    path = write_json("vex.json", {"unknown": True})
    with pytest.raises(InputError):
        load_vex(path)


def test_openvex_missing_statements(write_json: Callable[[str, object], str]) -> None:
    path = write_json("vex.json", {"@context": "https://openvex.dev/ns/v0.2.0"})
    with pytest.raises(InputError):
        load_vex(path)
