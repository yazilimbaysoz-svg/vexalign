# vexalign

> **Baysöz Labs** · `baysozlabs@proton.me` · https://github.com/yazilimbaysoz-svg

**Offline SBOM ↔ VEX consistency and contradiction oracle with deterministic
SARIF 2.1.0 CI gates.**

[![CI](https://github.com/yazilimbaysoz-svg/vexalign/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/vexalign/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.13%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Standard](https://img.shields.io/badge/SARIF-2.1.0-purple.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![Vendor](https://img.shields.io/badge/vendor-Bays%C3%B6z%20Labs-0b7285.svg)](https://github.com/yazilimbaysoz-svg)
[![Dependencies](https://img.shields.io/badge/runtime%20dependencies-0-brightgreen.svg)](pyproject.toml)

`vexalign` answers a narrow, high-stakes question that scanners do not:
**does the exploitability evidence actually apply to the software we ship?**

It ingests SBOMs and VEX documents, reconciles product identity and version
constraints, detects orphan products, contradictions, stale or unjustified
claims, then emits deterministic text, JSON or SARIF for CI. It is offline, has
zero runtime dependencies, and never executes input.

---

## Why this exists

An SBOM lists components. A VEX document claims whether a vulnerability affects
them. The join between the two is where supply-chain sign-off quietly breaks:

- a `not_affected` statement names `lodash@4.17.20`, but you ship `4.17.21`;
- a VEX product does not exist in the SBOM at all, yet its CVE is treated as
  cleared;
- a vendor CSAF and an internal OpenVEX disagree about the same product;
- a clearing claim has no justification or is years old.

`vexalign` turns each of those into a stable rule, a severity, a location and a
SARIF result — with a reproducible exit code. See
[`docs/MARKET_RESEARCH.md`](docs/MARKET_RESEARCH.md) for the full ecosystem
analysis and the 2026–2027 regulatory drivers (EU CRA full application:
11 December 2027).

---

## Features

- **Formats in:** CycloneDX 1.4–1.6, SPDX 2.3 JSON (SBOM); OpenVEX 0.2.0,
  CSAF 2.0, CycloneDX VEX (exploitability).
- **Semantics:** versionless identity resolution, exact version constraints,
  and `vers:` interval evaluation per the package-url VERS standard.
- **14 stable rules** (`VA001`–`VA014`) across coverage, consistency, freshness,
  version scope and SBOM quality.
- **Deterministic output:** sorted findings, stable JSON, stable SARIF; pin
  `--as-of` for byte-reproducible decisions.
- **CI-native:** `--fail-on`, SARIF 2.1.0, exit codes `0/1/2`.
- **Portable:** Python 3.13+, standard library only, no network, no subprocess,
  no local model.

---

## Install

Requires Python 3.13+ and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/yazilimbaysoz-svg/vexalign.git
cd vexalign
uv venv
uv pip install -e .
```

Run it:

```bash
uv run vexalign --version
uv run vexalign --help
```

Or use it as a library:

```python
from vexalign.ingest import load_sbom, load_vex
from vexalign.reconcile import ScanConfig, reconcile

sbom = load_sbom("examples/app.cdx.json")
vex = load_vex("examples/advisories.openvex.json")
findings = reconcile([sbom], [vex], ScanConfig())
for finding in findings:
    print(finding.rule_id, finding.severity.value, finding.message)
```

---

## Quick start

The repository ships an adversarial inventory under [`examples/`](examples/):
an SBOM with a duplicated component and a dangling edge, an OpenVEX file with a
version-mismatched clear, an unjustified `not_affected` and an orphan product,
and a CSAF file that contradicts the OpenVEX for the same product.

```bash
uv run vexalign scan \
  --sbom examples/app.cdx.json \
  --vex examples/advisories.openvex.json \
  --vex examples/rebuttal.csaf.json \
  --as-of 2026-12-06T00:00:00Z
```

Real output (exit code `1`, gate fails on `high`):

```text
vexalign 0.1.0 - Baysöz Labs <baysozlabs@proton.me>
as-of: 2026-12-06T00:00:00+00:00 | SBOM: 1 file(s), 5 component(s) | VEX: 2 file(s), 6 statement(s)

[HIGH] VA001 examples/advisories.openvex.json#2
    VEX product pkg:npm/ghost@1.0.0 (CVE-2024-3333) is not present in any SBOM
[HIGH] VA002 examples/advisories.openvex.json#0
    Conflicting VEX statuses for CVE-2024-1111 on pkg/npm/lodash: affected, not_affected
[HIGH] VA002 examples/rebuttal.csaf.json#0
    Conflicting VEX statuses for CVE-2024-1111 on pkg/npm/lodash: affected, not_affected
[MEDIUM] VA003 examples/advisories.openvex.json#1
    not_affected statement for CVE-2024-2222 has no justification
[MEDIUM] VA004 examples/advisories.openvex.json#3
    Statement for CVE-2024-4444 is 704 days old (limit 365)
[HIGH] VA008 examples/advisories.openvex.json#0
    VEX targets pkg:npm/lodash@4.17.20 version(s) =4.17.20 but the SBOM has 4.17.21
[MEDIUM] VA008 examples/rebuttal.csaf.json#0
    VEX targets LODASH-4.17.20 version(s) =4.17.20 but the SBOM has 4.17.21
[MEDIUM] VA008 examples/rebuttal.csaf.json#1
    VEX targets LODASH-4.17.20 version(s) =4.17.20 but the SBOM has 4.17.21
[LOW] VA009 examples/app.cdx.json#2
    Duplicate SBOM component identity (2 occurrences): pkg:npm/lodash@4.17.21
[MEDIUM] VA011 examples/app.cdx.json
    Dependency edge root -> missing-internal-lib references an unknown component

Summary: 10 finding(s) - critical 0, high 4, medium 5, low 1, info 0
Highest severity: high | fail-on: high
Gate: FAIL
```

To demonstrate that the same evidence passes a laxer policy without changing the
input:

```bash
uv run vexalign scan \
  --sbom examples/app.cdx.json \
  --vex examples/advisories.openvex.json \
  --vex examples/rebuttal.csaf.json \
  --as-of 2026-12-06T00:00:00Z \
  --fail-on none
# ... same findings ...
# Gate: PASS  (exit code 0)
```

---

## Usage

```text
vexalign scan --sbom FILE [--sbom FILE ...] --vex FILE [--vex FILE ...]
              [--format text|json|sarif]
              [--fail-on none|info|low|medium|high|critical]
              [--max-age-days N] [--as-of ISO8601]
              [--output FILE]

vexalign rules [--format text|json]
vexalign --version
```

| Flag | Meaning |
| --- | --- |
| `--sbom` | SBOM file (CycloneDX or SPDX 2.3 JSON); repeatable |
| `--vex` | VEX file (OpenVEX, CSAF 2.0, CycloneDX VEX); repeatable |
| `--format` | `text` (default), `json`, or `sarif` |
| `--fail-on` | Minimum severity that fails the gate (default `high`; `none` disables) |
| `--max-age-days` | Freshness window for statements (default `365`, negative disables) |
| `--as-of` | Evaluation timestamp for deterministic freshness checks |
| `--output`, `-o` | Write the report to a file instead of stdout |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Gate passed |
| `1` | Gate failed (at least one finding at or above `--fail-on`) |
| `2` | Usage or input error |

### CI with SARIF

```bash
uv run vexalign scan \
  --sbom sbom.cdx.json \
  --vex advisories.openvex.json \
  --format sarif \
  --output vexalign.sarif \
  --fail-on high
```

Upload `vexalign.sarif` to GitHub code scanning (or any SARIF 2.1.0 consumer).
The SARIF driver declares all rules with descriptions, help URIs, tags and
severity mapping, and each result carries a stable `partialFingerprints` value.

---

## Rule catalogue

| ID | Default severity | What it catches |
| --- | --- | --- |
| `VA001` | high / medium | VEX product absent from every SBOM |
| `VA002` | high | Contradictory statuses for the same product + vulnerability |
| `VA003` | medium | `not_affected` without a justification |
| `VA004` | medium | Statement older than the freshness window |
| `VA005` | high | Unrecognized status |
| `VA006` | low | Missing or malformed vulnerability identifier |
| `VA007` | high | Invalid package URL |
| `VA008` | high / medium | Version constraint does not cover the shipped version |
| `VA009` | low | Duplicate SBOM component identity |
| `VA010` | medium | SBOM component without a version |
| `VA011` | medium | Dangling dependency edge |
| `VA012` | low | Missing or unparseable timestamp |
| `VA013` | medium | Invalid CPE 2.3 identifier |
| `VA014` | low | Unsupported `vers:` expression |

`VA001` and `VA008` escalate to `high` for clearing statuses
(`not_affected`, `fixed`) because those are the cases that can hide real risk.
Full detection and remediation notes live in [`docs/rules.md`](docs/rules.md).

---

## Architecture

```text
SBOM (CycloneDX / SPDX) ─┐
                         ├─► ingest ─► normalized models ─► reconcile ─► report
VEX (OpenVEX/CSAF/CDX) ──┘                 (VA001..VA014)      │
                                                               ├─► text
                                                               ├─► JSON
                                                               └─► SARIF 2.1.0
```

- **Ingest** flattens documents into `Component` and `VexStatement` records.
- **Reconcile** resolves versionless identity (purl → CPE → name), evaluates
  version constraints with VERS interval semantics, checks freshness and
  justifications, and groups statements for contradictions.
- **Report** produces deterministic text/JSON/SARIF and a severity gate.

There is no global state, no network I/O, no subprocess execution and no
wall-clock read inside the engine. See
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the data model, rule
semantics and threat model.

### Supported input dialects

| Kind | Formats |
| --- | --- |
| SBOM | CycloneDX 1.4–1.6 JSON, SPDX 2.3 JSON |
| VEX | OpenVEX 0.2.0 JSON, CSAF 2.0 JSON (VEX profile), CycloneDX VEX |

SPDX 3.x graph documents are rejected with an explicit error; export SPDX 2.3
JSON instead. Unknown formats exit `2` rather than being guessed.

---

## Development

```bash
uv venv
uv pip install -e .
uv pip install pytest ruff semgrep

uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
```

All three gates are enforced in [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

```
src/vexalign/
  cli.py            argparse CLI, exit codes
  models.py         frozen models and severity ordering
  rules.py          stable rule catalogue
  purl.py           purl / CPE / vers parsing and comparison
  reconcile.py      identity, version and status reconciliation
  ingest/           sbom.py, vex.py
  report/           text.py, json_report.py, sarif.py, summary.py
tests/              unit, integration and determinism tests
docs/               market research, architecture, rule catalogue
examples/           adversarial inventory used in this README
```

---

## Security

`vexalign` is offline by design: no network, no subprocess, no code execution,
zero runtime dependencies. See [`SECURITY.md`](SECURITY.md) for the threat model
and the private disclosure process (`baysozlabs@proton.me`).

---

## License

MIT © 2026 **Baysöz Labs** <baysozlabs@proton.me>. See [`LICENSE`](LICENSE).

Built and maintained by **Baysöz Labs** — `baysozlabs@proton.me` —
https://github.com/yazilimbaysoz-svg
