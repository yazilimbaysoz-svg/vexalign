# Rule catalogue — vexalign

> Maintained by **Baysöz Labs** · `baysozlabs@proton.me` · MIT License

Every finding carries a stable rule identifier. Rule IDs never change meaning
within a major release, so downstream waivers, dashboards and SARIF suppression
rules remain valid.

| ID | Default severity | Title |
| --- | --- | --- |
| [VA001](#va001) | high / medium | VEX product absent from every SBOM |
| [VA002](#va002) | high | Contradictory statuses for the same product and vulnerability |
| [VA003](#va003) | medium | `not_affected` without a justification |
| [VA004](#va004) | medium | Statement older than the freshness window |
| [VA005](#va005) | high | Unrecognized status |
| [VA006](#va006) | low | Missing or malformed vulnerability identifier |
| [VA007](#va007) | high | Invalid package URL |
| [VA008](#va008) | high / medium | Version constraint mismatch |
| [VA009](#va009) | low | Duplicate SBOM component identity |
| [VA010](#va010) | medium | SBOM component without a version |
| [VA011](#va011) | medium | Dangling dependency edge |
| [VA012](#va012) | low | Missing or unparseable timestamp |
| [VA013](#va013) | medium | Invalid CPE 2.3 identifier |
| [VA014](#va014) | low | Unsupported `vers:` expression |

---

## VA001 — VEX product absent from every SBOM

**Severity:** high for `not_affected`/`fixed`, medium otherwise.

The statement targets a product identity that does not occur in any supplied
SBOM. A clearing statement for an unlisted product can mask a dependency that is
actually present under a different identity, or reveal that the SBOM is
incomplete.

**Remediation:** confirm the product really exists in the inventory; correct the
purl/CPE or regenerate the SBOM. Do not widen identity matching by hand.

---

## VA002 — Contradictory statuses

**Severity:** high.

For the same `(identity, version-signature, vulnerability)`, at least one source
says `not_affected`/`fixed` while another says `affected`/`under_investigation`.
Automation that takes the first or last statement will silently pick an outcome.

**Remediation:** reconcile the sources, keep the most authoritative and recent
statement, and remove or supersede the conflicting one.

---

## VA003 — `not_affected` without justification

**Severity:** medium.

A `not_affected` statement must explain *why* (for example
`vulnerable_code_not_present`, `code_not_reachable`, `requires_configuration`).
Without a justification the claim is not auditable.

**Remediation:** add a justification or a supporting impact statement.

---

## VA004 — Stale statement

**Severity:** medium.

The statement timestamp is older than `--max-age-days` relative to `--as-of`.
Exploitability changes over time; stale claims should be reviewed.

**Remediation:** refresh the statement or raise the freshness window with a
documented rationale.

---

## VA005 — Unrecognized status

**Severity:** high.

The status is outside the canonical vocabulary (`not_affected`, `affected`,
`fixed`, `under_investigation`). Ambiguous statuses cannot be gated reliably.

**Remediation:** map the source status to the canonical vocabulary.

---

## VA006 — Malformed vulnerability identifier

**Severity:** low.

The vulnerability identifier is empty or implausibly short, which prevents
correlation with advisory data.

**Remediation:** populate a CVE, GHSA, OSV, RUSTSEC, PYSEC or vendor advisory
identifier.

---

## VA007 — Invalid package URL

**Severity:** high.

A purl could not be parsed. Invalid identifiers break matching between SBOM
components and VEX products.

**Remediation:** regenerate the identifier with the correct
`pkg:type/namespace/name@version` syntax.

---

## VA008 — Version constraint mismatch

**Severity:** high for clearing statuses, medium otherwise.

A version-scoped statement does not cover any version of the matching identity
in the SBOM. For example, a VEX clears `lodash@4.17.20` while the SBOM ships
`lodash@4.17.21`. Applying the clear to the shipped version would hide a real
finding.

Version constraints come from explicit product versions, CycloneDX
`affects[].versions` and `vers:` ranges. `vers:` expressions are evaluated with
interval semantics from the package-url VERS standard.

**Remediation:** confirm the affected range, update the statement, or update the
shipment. If the range is unsupported, see `VA014`.

---

## VA009 — Duplicate component identity

**Severity:** low.

The same component identity (canonical purl, CPE or `name@version`) appears more
than once. This makes ownership and vulnerability attribution ambiguous.

**Remediation:** de-duplicate the SBOM or merge duplicate `bom-ref` entries.

---

## VA010 — Component without a version

**Severity:** medium.

A component has no version, so it cannot be matched to version-scoped advisories
or VEX statements.

**Remediation:** populate the version from the build metadata.

---

## VA011 — Dangling dependency edge

**Severity:** medium.

A dependency edge points at a component that is not defined in the document,
leaving a hole in the dependency graph used for reachability.

**Remediation:** add the missing component or remove the stale edge.

---

## VA012 — Missing or unparseable timestamp

**Severity:** low.

Without a valid timestamp a statement cannot be evaluated for freshness or
ordering.

**Remediation:** add an ISO 8601 timestamp (CNF `current_release_date` for CSAF,
document or statement `timestamp` for OpenVEX).

---

## VA013 — Invalid CPE 2.3 identifier

**Severity:** medium.

A CPE could not be parsed as the 13-field CPE 2.3.0 form, which breaks
vendor/product matching.

**Remediation:** re-export the CPE in the `cpe:2.3:` formatted-string style.

---

## VA014 — Unsupported `vers:` expression

**Severity:** low.

A `vers:` range could not be parsed. The statement is **not** silently treated
as matching; the limitation is reported so it can be corrected.

**Remediation:** provide a valid `vers:type/constraints` expression, or use an
exact version.

---

*Baysöz Labs — `baysozlabs@proton.me`.*
