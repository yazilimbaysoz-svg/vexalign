# PLAN — vexalign

> Maintained by **Baysöz Labs** · `baysozlabs@proton.me` · MIT License

This plan describes how `vexalign` is built, verified and released. It is a
living document; completed items are kept for traceability.

---

## 1. Problem statement

SBOM files describe what is shipped. VEX files describe whether a vulnerability
affects a product. Neither is trustworthy for CI gating unless the two are
reconciled: products must exist in the inventory, version constraints must cover
the shipped versions, and clearing claims must not contradict each other or be
stale. Existing tooling generates and matches, but rarely provides a
deterministic, offline, cross-document reconciliation gate with SARIF output.

## 2. Goals

- Offline, dependency-free Python 3.13+ CLI and importable library.
- Ingest CycloneDX 1.4–1.6, SPDX 2.3, OpenVEX 0.2.0, CSAF 2.0, CycloneDX VEX.
- Reconcile identity, version constraints (`vers:` interval semantics) and
  status semantics with stable rule IDs.
- Deterministic text, JSON and SARIF 2.1.0 output.
- Configurable severity gate and reproducible `--as-of` evaluation.

## 3. Non-goals

- No vulnerability database download, scanning, or advisory API calls.
- No SBOM generation.
- No automatic remediation of documents.
- No local LLM or probabilistic decision-making.
- No execution of any content from input documents.

## 4. Workstreams and status

| Phase | Scope | Status |
| --- | --- | --- |
| P0 | Repository scaffold, packaging, governance files | done |
| P1 | purl / vers / CPE core with tests | done |
| P2 | SBOM ingest (CycloneDX, SPDX 2.3) | done |
| P3 | VEX ingest (OpenVEX, CSAF, CycloneDX VEX) | done |
| P4 | Reconciliation engine and 14 rules | done |
| P5 | Text/JSON/SARIF renderers and gate | done |
| P6 | CLI, examples, adversarial corpus | done |
| P7 | Quality gates (pytest, ruff, semgrep) | done |
| P8 | Legal review of neutral packaging and attribution | done |
| P9 | Public release | done |

## 5. Definition of done

A change is complete only when all of the following hold:

1. `uv venv && uv pip install -e .` succeeds from a clean checkout.
2. `uv pip install pytest && uv run pytest -q` passes with no failures.
3. `ruff check --select E,F,W,S,B .` reports zero findings.
4. `semgrep --config p/default --error .` reports zero findings.
5. New behaviour has tests, including at least one negative/adversarial case.
6. Documentation and `CHANGELOG.md` are updated when user-visible behaviour
   changes.
7. Every public file carries the Baysöz Labs attribution.

## 6. Testing strategy

- **Unit:** purl/vers/CPE parsing, SBOM/VEX ingest, each rule, renderers.
- **Integration:** `main()` invoked in-process (no subprocess) with temporary
  documents covering pass, fail, malformed and output-file paths.
- **Determinism:** repeated renders and repeated CLI runs must be byte-identical.
- **Adversarial corpus:** orphan products, version drift, contradictory sources,
  stale statements, invalid purls/CPEs, unsupported ranges and dangling edges.
- **Security:** Semgrep `p/default` on every commit; no network or subprocess in
  the runtime path.

## 7. Release checklist

- [x] Version bumped in `pyproject.toml` and `__init__.py`.
- [x] `CHANGELOG.md` updated.
- [x] All quality gates green.
- [x] Example inventory produces the documented output.
- [x] README output regenerated from a real run.
- [x] Attribution present in all public files.
- [x] MIT `LICENSE` includes the Baysöz Labs copyright line.

## 8. Roadmap (post 0.1.0)

- SPDX 3.x graph ingest.
- Additional VEX dialects behind the same normalized model.
- Configurable rule severity overrides loaded from a local policy file.
- Bounded suppression annotations with expiry, reported in SARIF.
- Multi-SBOM merge mode with provenance of each component.

## 9. Risks

| Risk | Control |
| --- | --- |
| Version semantics diverge per ecosystem | Documented neutral comparator; unsupported expressions reported (`VA014`) |
| Over-strict defaults block teams | `--fail-on` and stable IDs enable staged adoption |
| Silent format mis-detection | Explicit `InputError` for unknown/unsupported formats |
| Scope creep toward scanning | Non-goals are enforced in review |

---

*Baysöz Labs — `baysozlabs@proton.me`.*
