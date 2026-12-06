# vexalign — SBOM/VEX consistency oracle
# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Command-line interface for vexalign."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .errors import VexalignError
from .ingest import load_sbom, load_vex
from .models import Severity
from .reconcile import ScanConfig, reconcile
from .report import (
    ReportMeta,
    gate_failed,
    render_json,
    render_sarif,
    render_text,
)
from .rules import RULES

_ATTRIBUTION = "Baysöz Labs <baysozlabs@proton.me>"
_DESCRIPTION = (
    "Offline SBOM/VEX consistency and contradiction oracle with deterministic "
    f"SARIF CI gates. By {_ATTRIBUTION}."
)
_EPILOG = (
    f"Maintained by {_ATTRIBUTION}. "
    "Source: https://github.com/yazilimbaysoz-svg/vexalign"
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vexalign",
        description=_DESCRIPTION,
        epilog=_EPILOG,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__} - {_ATTRIBUTION}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser(
        "scan",
        help="reconcile SBOM documents against VEX documents",
        description=_DESCRIPTION,
        epilog=_EPILOG,
    )
    scan.add_argument(
        "--sbom",
        action="append",
        required=True,
        metavar="FILE",
        help="SBOM file (CycloneDX 1.4-1.6 or SPDX 2.3 JSON); repeatable",
    )
    scan.add_argument(
        "--vex",
        action="append",
        required=True,
        metavar="FILE",
        help="VEX file (OpenVEX 0.2.0, CSAF 2.0 or CycloneDX VEX JSON); repeatable",
    )
    scan.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="output format (default: text)",
    )
    scan.add_argument(
        "--fail-on",
        choices=("none", "info", "low", "medium", "high", "critical"),
        default="high",
        help="minimum severity that fails the gate (default: high)",
    )
    scan.add_argument(
        "--max-age-days",
        type=int,
        default=365,
        help="flag VEX statements older than this many days; negative disables (default: 365)",
    )
    scan.add_argument(
        "--as-of",
        metavar="ISO8601",
        default=None,
        help="evaluation timestamp for deterministic freshness checks (default: now, UTC)",
    )
    scan.add_argument(
        "--output",
        "-o",
        metavar="FILE",
        default=None,
        help="write the report to FILE instead of stdout",
    )

    rules = subparsers.add_parser(
        "rules",
        help="list the diagnostic rule catalogue",
        description=f"Diagnostic rule catalogue. By {_ATTRIBUTION}.",
        epilog=_EPILOG,
    )
    rules.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    return parser


def _resolve_as_of(value: str | None) -> datetime:
    if not value:
        return datetime.now(timezone.utc)
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _render_rules(rule_format: str) -> str:
    if rule_format == "json":
        payload = {
            "tool": {
                "name": "vexalign",
                "version": __version__,
                "vendor": "Baysöz Labs",
                "contact": "baysozlabs@proton.me",
            },
            "rules": [
                {
                    "id": RULES[rule_id].id,
                    "title": RULES[rule_id].title,
                    "description": RULES[rule_id].description,
                    "severity": RULES[rule_id].severity.value,
                    "tags": list(RULES[rule_id].tags),
                }
                for rule_id in sorted(RULES)
            ],
        }
        return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    lines = [f"vexalign {__version__} - {_ATTRIBUTION}", ""]
    for rule_id in sorted(RULES):
        rule = RULES[rule_id]
        lines.append(f"{rule.id} [{rule.severity.value}] {rule.title}")
        lines.append(f"  {rule.description}")
    return "\n".join(lines) + "\n"


def _command_rules(arguments: argparse.Namespace) -> int:
    sys.stdout.write(_render_rules(arguments.format))
    return 0


def _command_scan(arguments: argparse.Namespace) -> int:
    try:
        as_of = _resolve_as_of(arguments.as_of)
    except ValueError as exc:
        sys.stderr.write(f"vexalign: error: invalid --as-of value: {exc}\n")
        return 2
    try:
        sbom_documents = [load_sbom(path) for path in arguments.sbom]
        vex_documents = [load_vex(path) for path in arguments.vex]
    except VexalignError as exc:
        sys.stderr.write(f"vexalign: error: {exc}\n")
        return 2
    fail_on = None if arguments.fail_on == "none" else Severity(arguments.fail_on)
    config = ScanConfig(max_age_days=arguments.max_age_days, as_of=as_of)
    findings = reconcile(sbom_documents, vex_documents, config)
    failed = gate_failed(findings, fail_on)
    meta = ReportMeta(
        tool_version=__version__,
        sbom_paths=tuple(arguments.sbom),
        vex_paths=tuple(arguments.vex),
        component_count=sum(len(document.components) for document in sbom_documents),
        statement_count=sum(len(document.statements) for document in vex_documents),
        fail_on=fail_on,
        gate_failed=failed,
        as_of=as_of.isoformat(),
    )
    if arguments.format == "json":
        report = render_json(findings, meta)
    elif arguments.format == "sarif":
        report = render_sarif(findings, meta)
    else:
        report = render_text(findings, meta)
    if arguments.output:
        try:
            Path(arguments.output).write_text(report, encoding="utf-8")
        except OSError as exc:
            sys.stderr.write(f"vexalign: error: cannot write {arguments.output}: {exc}\n")
            return 2
        sys.stderr.write(
            f"vexalign: wrote {arguments.format} report to {arguments.output} "
            f"({'FAIL' if failed else 'PASS'})\n"
        )
    else:
        sys.stdout.write(report)
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    """Entry point returning a process exit code."""

    parser = _build_parser()
    arguments = parser.parse_args(argv)
    if arguments.command == "rules":
        return _command_rules(arguments)
    return _command_scan(arguments)


def entrypoint() -> None:
    """Console-script wrapper."""

    raise SystemExit(main())


if __name__ == "__main__":
    entrypoint()
