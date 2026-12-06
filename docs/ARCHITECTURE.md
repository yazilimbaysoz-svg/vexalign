# Architecture — vexalign

> Maintained by **Baysöz Labs** · `baysozlabs@proton.me` · MIT License

`vexalign` is a deterministic, offline reconciliation oracle. It reads SBOM and
VEX documents as data, normalizes them into a small internal model, applies a
fixed rule set, and renders findings as text, JSON or SARIF 2.1.0. It never
performs network I/O, never executes input, and has no runtime dependencies.

---

## 1. Pipeline

```
          +------------------+        +------------------+
  SBOM -->| ingest/sbom.py   |--+     | ingest/vex.py    |<-- VEX (OpenVEX,
          | CycloneDX / SPDX |  |     | OpenVEX / CSAF / |    CSAF, CycloneDX)
          +------------------+  |     | CycloneDX VEX    |
                                v     +------------------+
                       +-------------------------+
                       |      models.py          |
                       | Component / VexStatement|
                       +------------+------------+
                                    |
                                    v
                       +-------------------------+
                       |     reconcile.py        |
                       | rules VA001..VA014      |
                       | purl / vers / CPE       |
                       +------------+------------+
                                    |
                                    v
              +---------------------+---------------------+
              |      report/summary.py (counts, gate)      |
              +----+------------------+------------------+--+
                   |                  |                  |
                   v                  v                  v
             report/text.py    report/json_report.py report/sarif.py
```

Stages are pure functions of their inputs plus `ScanConfig` (`max_age_days`,
`as_of`). There is no global state and no wall-clock read inside the engine;
the CLI resolves "now" once and passes it in, which is what makes `--as-of`
reproducible.

---

## 2. Module responsibilities

| Module | Responsibility |
| --- | --- |
| `vexalign/cli.py` | Argument parsing, orchestration, exit codes |
| `vexalign/models.py` | Frozen dataclasses, severity ordering, status vocabulary |
| `vexalign/rules.py` | Stable rule catalogue (ID, title, description, severity) |
| `vexalign/purl.py` | purl parsing, CPE 2.3 parsing, version compare, `vers:` intervals |
| `vexalign/ingest/sbom.py` | CycloneDX 1.4–1.6 and SPDX 2.3 flattening |
| `vexalign/ingest/vex.py` | OpenVEX 0.2.0, CSAF 2.0, CycloneDX VEX normalization |
| `vexalign/reconcile.py` | Identity resolution, version matching, rule evaluation |
| `vexalign/report/*` | Text, stable JSON, SARIF 2.1.0, summaries and gate logic |
| `vexalign/io_utils.py` | Safe JSON loading with explicit errors |

---

## 3. Internal model

```python
Component(source, index, purl, cpe, name, version, bom_ref, ecosystem)
VexStatement(
    source, index, vuln_id, status, product_raw,
    product_purl, product_cpe, product_name,
    product_version, product_versions, product_ranges,
    justification, action_statement, timestamp,
)
Finding(rule_id, severity, message, path, component, vuln_id, index)
```

`SbomDocument` additionally carries flattened components, dependency edges and
the set of known `bom-ref`/`SPDXID` identifiers. `VexDocument` carries the
normalized statements. Documents are never mutated after ingest.

---

## 4. Identity and matching

A component's **identity** is versionless:

1. purl base key (`pkg:type/namespace/name`, lowercased) when a valid purl
   exists;
2. otherwise CPE base (`cpe:2.3:part:vendor:product`, lowercased);
3. otherwise `name:<lowercased name>`.

A VEX statement's identity is derived in the same order from its purl, CPE,
name, or raw product reference. Matching is **identity first, then version
constraint**:

- No candidates for the identity → `VA001` (orphan).
- Candidates exist but a version constraint excludes all of them → `VA008`
  (version mismatch).
- No version constraint → the statement applies to all versions of the
  identity (e.g. a whole-product statement).

Version constraints come from an explicit product version, a list of exact
versions (CycloneDX `affects[].versions[].version`), or `vers:` ranges
(CycloneDX `affects[].versions[].range`). An unsupported `vers:` expression is
reported as `VA014` and is *not* silently treated as matching.

### 4.1 `vers:` interval semantics

The implementation follows the package-url VERS standard rather than treating
`|` as a boolean OR. For example:

- `vers:npm/>=1.0.0|<2.0.0` is the interval `[1.0.0, 2.0.0)`.
- `vers:generic/>=1.0.0|!=1.5.0` includes versions `>=1.0.0` except `1.5.0`.
- `vers:generic/*` matches everything.
- `vers:generic/1.2.3` matches exactly `1.2.3`.

Constraints are sorted by version and evaluated with the normative
first/last/pairwise procedure, including equality handling for `<=`/`>=`
boundaries and `!=` exclusions. Version comparison is ecosystem-neutral: numeric
segments compare numerically, alphabetic segments lexically, and pre-release
suffixes are ordered after the release (a documented limitation shared with many
SBOM tools).

---

## 5. Rule catalogue

| ID | Severity | Purpose |
| --- | --- | --- |
| `VA001` | high / medium | VEX product absent from every SBOM |
| `VA002` | high | Contradictory statuses for same product+vulnerability |
| `VA003` | medium | `not_affected` without justification |
| `VA004` | medium | Statement older than `--max-age-days` |
| `VA005` | high | Unrecognized status |
| `VA006` | low | Missing/malformed vulnerability identifier |
| `VA007` | high | Invalid purl |
| `VA008` | high / medium | Version constraint mismatch |
| `VA009` | low | Duplicate component identity |
| `VA010` | medium | Component without a version |
| `VA011` | medium | Dangling dependency edge |
| `VA012` | low | Missing/unparseable timestamp |
| `VA013` | medium | Invalid CPE 2.3 identifier |
| `VA014` | low | Unsupported `vers:` expression |

Severity is escalated for clearing statuses (`not_affected`, `fixed`) on
`VA001` and `VA008`, because those are the cases that can hide real risk.
Contradiction detection groups statements by
`(identity, version-signature, vulnerability)` and fires only when the group
contains both a clearing status and a risk status.

Full descriptions and remediation guidance are in [`docs/rules.md`](rules.md).

---

## 6. Determinism contract

Given identical inputs and an identical `--as-of`:

- findings are sorted by `(rule_id, path, index, message)`;
- JSON output uses sorted keys and stable field ordering;
- SARIF `rules` are sorted by rule ID and `ruleIndex` references that order;
- text output has no timestamps other than `--as-of`.

The test suite asserts byte-for-byte stability of repeated JSON renders and
repeated CLI runs.

---

## 7. Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Gate passed (no finding at or above `--fail-on`, or `--fail-on none`) |
| `1` | Gate failed (at least one finding at or above `--fail-on`) |
| `2` | Usage or input error (bad arguments, unreadable/invalid document) |

`--fail-on` accepts `none`, `info`, `low`, `medium`, `high`, `critical`.
The default is `high`.

---

## 8. SARIF mapping

- Tool driver: `name=vexalign`, `organization=Baysöz Labs`, `informationUri`
  points at the repository, and all rules are declared with
  `shortDescription`, `fullDescription`, `helpUri`, `defaultConfiguration.level`
  and tags.
- Results: `ruleId`, `ruleIndex`, `level`, `message.text`,
  `physicalLocation.artifactLocation.uri`, `region.startLine`,
  `partialFingerprints` and a `properties` bag with severity/component/vuln.
- Invocation properties record `gateFailed`, `failOn` and the contact address.

Severity maps to SARIF level: `low`/`info → note`, `medium → warning`,
`high`/`critical → error`.

---

## 9. Threat model and trust boundary

- **Inputs are untrusted data.** Parsing is JSON-only; no YAML tags, no
  templates, no deserialization of executable objects.
- **No network access** and no subprocess execution in the runtime path.
- **Bounded work.** Recursion in CycloneDX/CycloneDX-VEX is structural and
  shallow; documents are loaded fully into memory (suitable for CI artefacts).
- **No secret handling.** The tool reads the files it is given and writes the
  report it is asked to write.
- **Explicit failure.** Unknown SBOM/VEX formats and SPDX 3.x raise a clear
  `InputError` (exit `2`) rather than guessing.

See [`SECURITY.md`](../SECURITY.md) for the disclosure process.

---

## 10. Extension points

- **New rule:** add a `Rule` to `rules.py`, evaluate it in `reconcile.py`, and
  cover it with a dedicated test.
- **New SBOM dialect:** teach `ingest/sbom.py` to flatten it into `Component`
  objects; the engine is format-agnostic after ingest.
- **New VEX dialect:** normalize into `VexStatement` in `ingest/vex.py`.
- **New renderer:** consume `list[Finding]` plus `ReportMeta`.
- **Policy integration:** feed the JSON report or SARIF into OPA/Conftest,
  Kyverno or code scanning; rule IDs are stable for waivers.

---

*Baysöz Labs — `baysozlabs@proton.me`.*
