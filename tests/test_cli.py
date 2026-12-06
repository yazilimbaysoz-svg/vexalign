# vexalign — SBOM/VEX consistency oracle
# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""End-to-end CLI tests that exercise main() without spawning subprocesses."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from vexalign.cli import main


def _sbom_payload() -> dict[str, object]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {
                "bom-ref": "pkg:npm/lodash@4.17.21",
                "type": "library",
                "name": "lodash",
                "version": "4.17.21",
                "purl": "pkg:npm/lodash@4.17.21",
            }
        ],
    }


def _vex_payload() -> dict[str, object]:
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.test/vex/1",
        "timestamp": "2026-12-01T00:00:00Z",
        "statements": [
            {
                "vulnerability": {"name": "CVE-2024-1234"},
                "products": ["pkg:npm/lodash@4.17.20"],
                "status": "not_affected",
                "justification": "vulnerable_code_not_present",
            }
        ],
    }


def _scan_args(sbom: str, vex: str, *extra: str) -> list[str]:
    return ["scan", "--sbom", sbom, "--vex", vex, "--as-of", "2026-12-06T00:00:00Z", *extra]


def test_scan_gate_pass(write_json: Callable[[str, object], str], capsys) -> None:
    sbom = write_json("sbom.json", _sbom_payload())
    vex = write_json("vex.json", _vex_payload())
    code = main(_scan_args(sbom, vex, "--fail-on", "none"))
    captured = capsys.readouterr()
    assert code == 0
    assert "VA008" in captured.out
    assert "Gate: PASS" in captured.out


def test_scan_gate_fail(write_json: Callable[[str, object], str], capsys) -> None:
    sbom = write_json("sbom.json", _sbom_payload())
    vex = write_json("vex.json", _vex_payload())
    code = main(_scan_args(sbom, vex))
    captured = capsys.readouterr()
    assert code == 1
    assert "Gate: FAIL" in captured.out


def test_scan_json_format(write_json: Callable[[str, object], str], capsys) -> None:
    sbom = write_json("sbom.json", _sbom_payload())
    vex = write_json("vex.json", _vex_payload())
    code = main(_scan_args(sbom, vex, "--format", "json", "--fail-on", "none"))
    captured = capsys.readouterr()
    assert code == 0
    payload = json.loads(captured.out)
    assert payload["tool"]["vendor"] == "Baysöz Labs"
    assert payload["summary"]["total"] == 1


def test_scan_sarif_output_file(
    write_json: Callable[[str, object], str], capsys, tmp_path: Path
) -> None:
    sbom = write_json("sbom.json", _sbom_payload())
    vex = write_json("vex.json", _vex_payload())
    target = tmp_path / "report.sarif"
    code = main(
        _scan_args(sbom, vex, "--format", "sarif", "--fail-on", "none", "-o", str(target))
    )
    captured = capsys.readouterr()
    assert code == 0
    assert captured.out == ""
    assert "wrote sarif report" in captured.err
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert payload["runs"][0]["tool"]["driver"]["organization"] == "Baysöz Labs"


def test_scan_deterministic(write_json: Callable[[str, object], str], capsys) -> None:
    sbom = write_json("sbom.json", _sbom_payload())
    vex = write_json("vex.json", _vex_payload())
    main(_scan_args(sbom, vex, "--fail-on", "none"))
    first = capsys.readouterr().out
    main(_scan_args(sbom, vex, "--fail-on", "none"))
    second = capsys.readouterr().out
    assert first == second


def test_scan_invalid_sbom(write_json: Callable[[str, object], str], capsys) -> None:
    sbom = write_json("bad.json", {"hello": "world"})
    vex = write_json("vex.json", _vex_payload())
    code = main(_scan_args(sbom, vex))
    captured = capsys.readouterr()
    assert code == 2
    assert "unsupported SBOM format" in captured.err


def test_scan_invalid_as_of(write_json: Callable[[str, object], str], capsys) -> None:
    sbom = write_json("sbom.json", _sbom_payload())
    vex = write_json("vex.json", _vex_payload())
    code = main(["scan", "--sbom", sbom, "--vex", vex, "--as-of", "not-a-date"])
    captured = capsys.readouterr()
    assert code == 2
    assert "invalid --as-of" in captured.err


def test_version_flag(capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    output = capsys.readouterr().out
    assert "vexalign 0.1.0" in output
    assert "baysozlabs@proton.me" in output


def test_help_flag(capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    output = capsys.readouterr().out
    assert "Baysöz Labs" in output
    assert "baysozlabs@proton.me" in output


def test_rules_text(capsys) -> None:
    code = main(["rules"])
    output = capsys.readouterr().out
    assert code == 0
    assert "VA001" in output
    assert "Baysöz Labs" in output


def test_rules_json(capsys) -> None:
    code = main(["rules", "--format", "json"])
    output = capsys.readouterr().out
    assert code == 0
    payload = json.loads(output)
    assert payload["tool"]["vendor"] == "Baysöz Labs"
    assert len(payload["rules"]) >= 14
