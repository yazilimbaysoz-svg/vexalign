# Changelog

> Maintained by **Baysöz Labs** · `baysozlabs@proton.me` · MIT License

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] — 2026-12-06

### Added

- Offline SBOM/VEX reconciliation engine with 14 stable rules
  (`VA001`–`VA014`).
- SBOM ingest for CycloneDX 1.4–1.6 and SPDX 2.3 JSON, including nested
  CycloneDX components and dependency edges.
- VEX ingest for OpenVEX 0.2.0, CSAF 2.0 and CycloneDX VEX.
- Package URL (purl) parsing and normalization, including namespaces,
  qualifiers and subpaths.
- CPE 2.3.0 formatted-string parsing for vendor/product/version matching.
- `vers:` version-range evaluation using the package-url VERS interval
  containment procedure.
- Identity and version-constraint reconciliation with severity escalation for
  clearing statements (`not_affected`, `fixed`).
- Cross-source contradiction detection with version-scoped grouping.
- Deterministic text, JSON and SARIF 2.1.0 renderers.
- Severity gate via `--fail-on` and reproducible freshness evaluation via
  `--as-of`.
- `rules` subcommand that lists the diagnostic catalogue in text or JSON.
- Adversarial example inventory under `examples/`.
- Quality gates: `pytest`, `ruff check --select E,F,W,S,B`, and
  `semgrep --config p/default --error`.
- Enterprise documentation: market research, architecture, plan, security
  policy and rule catalogue.

### Notes

- SPDX 3.x graph documents are intentionally rejected with an explicit error;
  export SPDX 2.3 JSON instead.
- Version comparison is ecosystem-neutral and documented; unsupported `vers:`
  expressions are reported rather than guessed.

[0.1.0]: https://github.com/yazilimbaysoz-svg/vexalign/releases/tag/v0.1.0
