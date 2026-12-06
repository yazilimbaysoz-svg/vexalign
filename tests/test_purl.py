# vexalign — SBOM/VEX consistency oracle
# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Tests for purl, vers and CPE helpers."""

from __future__ import annotations

from vexalign.purl import (
    VersionRange,
    compare_versions,
    cpe_base_key,
    parse_cpe,
    parse_purl,
    purl_base_key,
)


def test_parse_purl_full() -> None:
    parsed = parse_purl("pkg:npm/%40scope/app@1.2.3?arch=x64#dist")
    assert parsed is not None
    assert parsed.type == "npm"
    assert parsed.namespace == "@scope"
    assert parsed.name == "app"
    assert parsed.version == "1.2.3"
    assert ("arch", "x64") in parsed.qualifiers
    assert parsed.subpath == "dist"
    assert parsed.base_key() == "pkg/npm/@scope/app"
    assert parsed.canonical() == "pkg:npm/@scope/app@1.2.3?arch=x64#dist"


def test_parse_purl_without_version() -> None:
    parsed = parse_purl("pkg:pypi/requests")
    assert parsed is not None
    assert parsed.version is None
    assert purl_base_key("pkg:pypi/requests") == "pkg/pypi/requests"


def test_parse_purl_invalid() -> None:
    for value in ("", "npm/requests", "pkg:", "pkg:npm/", None):
        assert parse_purl(value) is None


def test_compare_versions_numeric() -> None:
    assert compare_versions("1.10.0", "1.2.0") == 1
    assert compare_versions("v1.2.0", "1.2.0") == 0
    assert compare_versions("1.2.0", "1.2.1") == -1


def test_version_range_or_and() -> None:
    parsed = VersionRange.parse("vers:npm/>=1.0.0|<2.0.0")
    assert parsed is not None
    assert parsed.contains("1.5.0") is True
    assert parsed.contains("2.0.0") is False
    assert parsed.contains("0.9.0") is False


def test_version_range_not_equal_and_wildcard() -> None:
    parsed = VersionRange.parse("vers:generic/>=1.0.0|!=1.5.0")
    assert parsed is not None
    assert parsed.contains("1.4.0") is True
    assert parsed.contains("1.5.0") is False
    wildcard = VersionRange.parse("vers:generic/*")
    assert wildcard is not None
    assert wildcard.contains("9.9.9") is True


def test_version_range_invalid() -> None:
    assert VersionRange.parse("nonsense") is None
    assert VersionRange.parse("vers:generic/") is None
    assert VersionRange.parse("vers:generic/>=1.0.0|") is None
    assert VersionRange.parse("vers:generic") is None


def test_version_range_contains_without_version() -> None:
    parsed = VersionRange.parse("vers:generic/>=1.0.0")
    assert parsed is not None
    assert parsed.contains(None) is None


def test_parse_cpe() -> None:
    cpe = parse_cpe("cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*")
    assert cpe is not None
    assert cpe.part == "a"
    assert cpe.vendor == "openssl"
    assert cpe.product == "openssl"
    assert cpe.version == "3.0.0"
    assert cpe_base_key("cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*") == (
        "cpe:2.3:a:openssl:openssl"
    )


def test_parse_cpe_invalid() -> None:
    assert parse_cpe("cpe:/a:openssl:openssl:3.0.0") is None
    assert parse_cpe("cpe:2.3:a:openssl") is None
    assert parse_cpe(None) is None
