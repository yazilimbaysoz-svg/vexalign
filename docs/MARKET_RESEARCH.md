# Market Research — SBOM/VEX Exploitability Reconciliation

> Prepared by **Baysöz Labs** · `baysozlabs@proton.me` · https://github.com/yazilimbaysoz-svg

This document explains why `vexalign` exists, who needs it, what the ecosystem
already does well, and where a deterministic, offline reconciliation gate is
still missing. It is written for platform engineering, DevSecOps and compliance
stakeholders who already ship SBOMs and now need to make defensible
exploitability decisions.

---

## 1. Executive summary

Software composition analysis has moved from *"do we have an SBOM?"* to *"can we
prove this vulnerability does not affect this exact artifact?"*. SBOM formats
(CycloneDX, SPDX) are now common, and Vulnerability Exploitability eXchange
(VEX) is the emerging mechanism for vendors and internal teams to state whether a
vulnerability is `not_affected`, `affected`, `fixed`, or still
`under_investigation` for a product.

The hard problem is no longer producing documents. It is **trusting them
together**. A VEX statement that names a package version which is *not* in the
SBOM, or two VEX documents that disagree about the same product, can silently
convert a real finding into a false "all clear". Scanners usually consume VEX,
but few verify that the VEX actually applies to the components and versions in
front of them, offline, with a stable exit code and machine-readable report.

`vexalign` is a small, dependency-free Python 3.13+ CLI/library that closes that
gap:

- ingest CycloneDX and SPDX 2.3 SBOMs;
- ingest OpenVEX 0.2.0, CSAF 2.0 and CycloneDX VEX;
- reconcile product identity, version constraints and status semantics;
- emit deterministic text, JSON and SARIF 2.1.0 output;
- fail CI on a configurable severity threshold.

It is intentionally offline: no network, no database, no local model, no
container runtime. That makes it usable in air-gapped build farms and
reproducible across machines.

---

## 2. Regulatory and industry drivers (2026–2027)

The timing is not accidental. Several forces converge on auditable
exploitability claims:

1. **EU Cyber Resilience Act (Regulation (EU) 2024/2847).** The regulation
   entered into force on 10 December 2024. Reporting obligations for actively
   exploited vulnerabilities and severe incidents apply from 11 September 2026,
   and the regulation applies in full from 11 December 2027. Manufacturers of
   products with digital elements are expected to identify components, manage
   vulnerabilities and document their handling. VEX is the natural artefact for
   "this CVE does not affect this product, and here is why".
2. **US federal software supply-chain policy.** Executive Order 14028 and the
   NTIA "Minimum Elements for an SBOM" established SBOM expectations for
   federal suppliers; CISA continues to publish SBOM and VEX guidance.
3. **Vendor advisory standardisation.** CSAF 2.0 became an OASIS standard in
   2023 and is used by large vendors to publish machine-readable advisories and
   VEX profiles. OpenVEX 0.2.0 provides a compact, OpenSSF-aligned VEX document
   format, and CycloneDX embeds VEX-style `vulnerabilities[].analysis` directly
   in the BOM.
4. **Procurement and insurance questionnaires.** Buyers increasingly ask not
   only for an SBOM but for evidence that known vulnerabilities were triaged.
   A reproducible gate produces that evidence automatically.

The direction is clear: **exploitability statements are becoming controlled
records**. Controlled records need validation, consistency checks and audit
trails — exactly what a linter-style gate provides.

---

## 3. Ecosystem map

The tooling landscape is healthy at the edges and thin in the middle.

| Layer | Representative open-source projects | What they do well |
| --- | --- | --- |
| SBOM generation | `anchore/syft`, `CycloneDX/cdxgen`, `aquasecurity/trivy` | Produce CycloneDX/SPDX from images, filesystems, source |
| SBOM storage / management | `DependencyTrack/dependency-track` | Aggregate inventories, correlate advisories, policy |
| Vulnerability matching | `anchore/grype`, `aquasecurity/trivy`, `google/osv-scanner` | Match components to advisories, honour VEX in some modes |
| VEX authoring | `openvex/vexctl`, CSAF tooling, vendor advisory feeds | Create OpenVEX/CSAF statements |
| Advisory standards | OASIS CSAF 2.0, OpenVEX 0.2.0, CycloneDX VEX | Machine-readable exploitability statements |
| Policy engines | Open Policy Agent/Conftest, Kyverno | Enforce arbitrary rules over structured input |
| Reporting | SARIF 2.1.0, GitHub code scanning | Surface findings in developer workflows |

The middle of the table — **cross-document semantic reconciliation with a
deterministic CI contract** — is where teams still assemble bespoke scripts.

Scanners are excellent at *matching*. They are not designed to answer questions
such as:

- Does every VEX product reference actually exist in this SBOM?
- Does the VEX version constraint cover the version we ship, or a nearby one?
- Do two advisory sources contradict each other for the same product?
- Is a `not_affected` claim justified, fresh and auditable?
- Will the build fail consistently if any of the above is false?

These are reconciliation questions, not matching questions.

---

## 4. The gap, stated precisely

A VEX document is a set of claims. An SBOM is a set of facts. A vulnerability
decision is only as trustworthy as the join between them. Four failure modes
recur in practice:

### 4.1 Orphan products (false all-clear)

A `not_affected` statement names a package or CPE that does not appear in the
SBOM. A naive pipeline that keys on vulnerability IDs may treat the CVE as
resolved even though the artifact under review was never described by the
statement. This is the most dangerous failure because it removes signal.

### 4.2 Version drift

A VEX statement clears `lodash@4.17.20`, but the SBOM ships `lodash@4.17.21`.
The identity matches, the vulnerability ID matches, and the status says
`not_affected`. Without version-constraint evaluation, the clearing decision is
applied to a version it was never about.

### 4.3 Contradictions across sources

Vendor CSAF, an internal OpenVEX file and a CycloneDX BOM may disagree. When
automation takes the first or last statement it sees, the outcome depends on
file ordering rather than evidence. Contradictions must be surfaced, not
silently resolved.

### 4.4 Undocumented or stale claims

`not_affected` without a justification, or a statement older than the
organisation's freshness policy, is not auditable. Compliance reviewers need
these gaps flagged before sign-off, not after an incident.

`vexalign` encodes each of these as a stable rule with a severity, a message, a
location and a SARIF result. Nothing is auto-fixed; the tool reports so humans
and policy can decide.

---

## 5. Why offline and deterministic

Supply-chain tooling sits on the critical path of regulated builds. Design
constraints follow:

- **Air-gapped CI.** Many regulated environments cannot call advisory APIs at
  build time. All inputs are files on disk.
- **Reproducibility.** Given the same inputs and `--as-of`, the output bytes are
  identical. This is required for attestations and audit replay.
- **No execution of untrusted content.** Documents are parsed as data. No
  templates, no shell, no code evaluation.
- **No local LLMs.** Exploitability decisions must be explainable by rules, not
  probabilistic text generation.
- **Stable rule IDs.** `VA001`…`VA014` never change meaning within a major
  version, so waivers and dashboards remain valid.

This is deliberately the opposite of a "smart" resolver: it is a boring,
inspectable oracle.

---

## 6. Differentiation

| Capability | Generic scanner + VEX | Policy engine only | `vexalign` |
| --- | --- | --- | --- |
| Parse CycloneDX / SPDX SBOM | Yes | Via library | Yes |
| Parse OpenVEX / CSAF / CycloneDX VEX | Partial | Via library | Yes |
| Version-range applicability (`vers:`) | Varies | Manual | Yes (interval semantics) |
| Orphan-product detection | Rare | Manual | Yes (`VA001`) |
| Cross-source contradiction detection | Rare | Manual | Yes (`VA002`) |
| Freshness / justification audit | Rare | Manual | Yes (`VA003`, `VA004`) |
| Deterministic offline output | Varies | Yes | Yes |
| Native SARIF 2.1.0 | Sometimes | Manual | Yes |
| Zero runtime dependencies | No | No | Yes |

`vexalign` is complementary: keep generating SBOMs with Syft/cdxgen, author VEX
with vexctl or vendor feeds, then run `vexalign` as the reconciliation gate.

---

## 7. Users and jobs to be done

- **Platform / release engineering:** block releases whose VEX evidence does not
  match the shipped SBOM.
- **DevSecOps:** attach SARIF to code scanning and track reconciliation debt.
- **Compliance / GRC:** produce a deterministic, timestamped record that
  exploitability claims were checked against the inventory.
- **Security research:** diff advisory ecosystems for contradictions and
  version-scope errors.

---

## 8. Success metrics

- Reconciliation findings surfaced per release (trend down over time).
- Percentage of VEX statements with a resolvable SBOM target.
- Percentage of `not_affected` statements carrying a justification.
- Median statement age against the freshness policy.
- Time to explain a vulnerability decision from a saved report.

---

## 9. Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| Over-strict gates block delivery | `--fail-on` threshold, stable rule IDs, scoped suppression via policy downstream |
| Input format diversity | Explicit supported-format errors; honesty over silent guessing |
| Version comparison differences per ecosystem | Documented, ecosystem-neutral comparator; unsupported `vers:` expressions reported as `VA014` |
| False contradictions from proxy/alias products | Identity is version-scoped; contradiction grouping is conservative |
| Tool becomes a single point of failure | MIT licensed, zero dependencies, small auditable codebase |

---

## 10. References

- Package URL **VERS** specification: https://github.com/package-url/vers-spec
- CycloneDX specification: https://cyclonedx.org/specification/overview/
- SPDX specification: https://spdx.dev/use/specifications/
- OASIS CSAF 2.0: https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html
- OpenVEX: https://github.com/openvex/spec
- OASIS SARIF 2.1.0: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
- EU Cyber Resilience Act, Regulation (EU) 2024/2847:
  https://eur-lex.europa.eu/eli/reg/2024/2847/oj
- NTIA minimum elements for an SBOM:
  https://www.ntia.gov/report/2021/minimum-elements-software-bill-materials-sbom

---

*Maintained by Baysöz Labs — `baysozlabs@proton.me`. This research note contains
qualitative analysis; it deliberately avoids unverifiable statistics.*
