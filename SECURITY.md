# Security Policy — vexalign

> Maintained by **Baysöz Labs** · `baysozlabs@proton.me` · MIT License

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |
| < 0.1 | No |

## Reporting a vulnerability

Please report suspected vulnerabilities privately to **baysozlabs@proton.me**.
Do not open a public issue for a security-sensitive report.

Include, where possible:

- the `vexalign --version` output,
- the input documents (minimised and de-identified),
- the command line used,
- the observed and expected behaviour,
- any crash trace or adverse resource usage.

We aim to acknowledge reports within 5 business days and to provide a
remediation plan or reasoned disposition within 30 days. Please allow a
coordinated disclosure window before publishing details.

## Threat model

`vexalign` is a local, offline analyser. The trust boundary is the set of input
files.

- **Inputs are untrusted data.** Documents are parsed as JSON only. There is no
  YAML tag handling, no template rendering, no code evaluation, no
  deserialization of executable objects, and no use of `eval`/`exec`.
- **No network access.** The runtime performs no DNS, HTTP or socket operations.
- **No subprocess execution.** The runtime does not spawn shells or child
  processes.
- **No secrets.** The tool reads only the files it is asked to read and writes
  only the report path it is given.
- **Bounded structures.** CycloneDX and CycloneDX-VEX component nesting is
  walked iteratively/structurally; documents are held in memory, which is
  appropriate for CI artefacts. Extremely large inputs are limited by the CI
  runner, not by hidden background workers.
- **Explicit failure.** Unknown or unsupported formats (including SPDX 3.x)
  raise an explicit error and exit `2`; the tool does not guess.

## Supply chain

- **Zero runtime dependencies.** `pyproject.toml` declares no `dependencies`.
- Build backend: `setuptools` (build-time only).
- Development tooling (`pytest`, `ruff`, `semgrep`) is pinned by range in the
  optional `dev` extra and executed in CI.
- The release is reproducible from source under the MIT license.

## Safe defaults

- Gate default is `--fail-on high`.
- `--fail-on none` is available for report-only adoption.
- `not_affected` and `fixed` statements that cannot be tied to a shipped
  component/version are escalated, because they can hide real risk.
- Unsupported `vers:` expressions are reported (`VA014`) and are never silently
  treated as matching.

## Hardening recommendations for operators

- Run `vexalign` in a container or sandbox with read-only inputs.
- Treat the produced SARIF/JSON as build artefacts and retain them for audit.
- Pin the tool version in CI and pin `--as-of` for reproducible decisions.
- Do not pipe untrusted reports into systems that auto-apply suppressions
  without review.

## Out of scope

- Correctness of third-party SBOM/VEX generation.
- Vulnerabilities in the software described *by* an input document.
- Denial of service caused by intentionally enormous inputs beyond the
  operator's own resource limits.

---

*Baysöz Labs — `baysozlabs@proton.me`.*
