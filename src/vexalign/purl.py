# vexalign — SBOM/VEX consistency oracle
# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Package URL (purl), version-range (vers) and CPE 2.3 helpers.

The implementation is intentionally dependency-free and deterministic. It
supports the subset of semantics required to reconcile SBOM components with
VEX product references; unsupported version-range syntax is reported as a
finding rather than guessed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote

_PURL_RE = re.compile(
    r"^pkg:(?P<type>[a-zA-Z0-9.+-]+)/"
    r"(?P<rest>[^?#]+)"
    r"(?:\?(?P<qualifiers>[^#]*))?"
    r"(?:#(?P<subpath>.*))?$"
)
_CPE_RE = re.compile(
    r"^cpe:2\.3:(?P<part>[aho*])"
    r":(?P<vendor>[^:]+)"
    r":(?P<product>[^:]+)"
    r":(?P<version>[^:]+)"
    r":(?P<rest>[^:]*)"
    r":(?P<rest2>[^:]*)"
    r":(?P<rest3>[^:]*)"
    r":(?P<rest4>[^:]*)"
    r":(?P<rest5>[^:]*)"
    r":(?P<rest6>[^:]*)"
    r":(?P<other>[^:]*)$"
)
_TOKEN_RE = re.compile(r"\d+|[a-zA-Z]+")
_COMPARATORS = ("<=", ">=", "!=", "<", ">", "=")
_EQUALITY_OPERATORS = frozenset({"=", "<=", ">="})


@dataclass(frozen=True)
class Purl:
    """A parsed package URL."""

    type: str
    namespace: str
    name: str
    version: str | None = None
    qualifiers: tuple[tuple[str, str], ...] = ()
    subpath: str | None = None

    def base_key(self) -> str:
        """Stable identity without the version, used for version-range matching."""

        parts = ["pkg", self.type]
        if self.namespace:
            parts.append(self.namespace.lower())
        parts.append(self.name.lower())
        return "/".join(parts)

    def canonical(self, *, include_version: bool = True) -> str:
        """Canonical textual representation of the package URL."""

        text = f"pkg:{self.type}/"
        if self.namespace:
            text += f"{self.namespace}/"
        text += self.name
        if include_version and self.version:
            text += f"@{self.version}"
        if self.qualifiers:
            query = "&".join(f"{key}={value}" for key, value in self.qualifiers)
            text += f"?{query}"
        if self.subpath:
            text += f"#{self.subpath}"
        return text

    def full_key(self) -> str:
        return self.canonical(include_version=True).lower()


def parse_purl(value: str | None) -> Purl | None:
    """Parse a package URL, returning ``None`` when the syntax is invalid."""

    if not value or not isinstance(value, str):
        return None
    cleaned = value.strip()
    match = _PURL_RE.match(cleaned)
    if match is None:
        return None
    ptype = match.group("type").lower()
    rest = match.group("rest")
    version: str | None = None
    separators = rest.rsplit("@", 1)
    if len(separators) == 2:
        rest = separators[0]
        version = unquote(separators[1]) or None
    raw_parts = rest.split("/")
    name = unquote(raw_parts[-1])
    if not name:
        return None
    namespace = "/".join(unquote(part) for part in raw_parts[:-1])
    qualifiers: list[tuple[str, str]] = []
    raw_qualifiers = match.group("qualifiers")
    if raw_qualifiers:
        for pair in raw_qualifiers.split("&"):
            if "=" not in pair:
                continue
            key, raw_value = pair.split("=", 1)
            qualifiers.append((unquote(key), unquote(raw_value)))
    subpath = match.group("subpath")
    return Purl(
        type=ptype,
        namespace=namespace,
        name=name,
        version=version,
        qualifiers=tuple(qualifiers),
        subpath=unquote(subpath) if subpath else None,
    )


def purl_base_key(value: str | None) -> str | None:
    """Return the versionless identity of a package URL, if valid."""

    parsed = parse_purl(value)
    if parsed is None:
        return None
    return parsed.base_key()


def _version_tokens(version: str) -> list[tuple[int, object]]:
    normalized = version.strip().lstrip("vV")
    tokens: list[tuple[int, object]] = []
    for chunk in re.split(r"[._\-+]", normalized):
        for token in _TOKEN_RE.findall(chunk):
            if token.isdigit():
                tokens.append((0, int(token)))
            else:
                tokens.append((1, token.lower()))
    return tokens


def compare_versions(left: str, right: str) -> int:
    """Deterministic, ecosystem-neutral version comparison.

    Numeric segments compare numerically, alphabetic segments lexically and
    numeric tokens sort before alphabetic ones. This mirrors common package
    manager behaviour for the versions seen in SBOM/VEX documents.
    """

    left_tokens = _version_tokens(left)
    right_tokens = _version_tokens(right)
    for ltoken, rtoken in zip(left_tokens, right_tokens, strict=False):
        if ltoken != rtoken:
            return -1 if ltoken < rtoken else 1
    if len(left_tokens) != len(right_tokens):
        return -1 if len(left_tokens) < len(right_tokens) else 1
    return 0


@dataclass(frozen=True)
class VersionRange:
    """A parsed ``vers:`` expression evaluated with interval semantics.

    Implements the containment procedure from the package-url VERS standard:
    the constraint sequence defines intervals; ``>=a|<b`` is the interval
    ``[a, b)`` rather than a boolean OR of independent comparators.
    """

    ecosystem: str
    constraints: tuple[tuple[str, str], ...]
    raw: str
    wildcard: bool = False

    @classmethod
    def parse(cls, expression: str | None) -> "VersionRange | None":
        if not expression or not isinstance(expression, str):
            return None
        stripped = expression.strip()
        if not stripped.startswith("vers:"):
            return None
        body = stripped[len("vers:") :]
        if "/" not in body:
            return None
        ecosystem, constraints_text = body.split("/", 1)
        if not ecosystem or not constraints_text:
            return None
        if constraints_text == "*":
            return cls(ecosystem=ecosystem, constraints=(), raw=stripped, wildcard=True)
        if constraints_text.startswith("|") or constraints_text.endswith("|"):
            return None
        segments = constraints_text.split("|")
        constraints: list[tuple[str, str]] = []
        for segment in segments:
            if not segment:
                return None
            operator = "="
            operand = segment
            for candidate in _COMPARATORS:
                if segment.startswith(candidate):
                    operator = candidate
                    operand = segment[len(candidate) :]
                    break
            if not operand:
                return None
            constraints.append((operator, unquote(operand)))
        constraints.sort(key=lambda item: _version_tokens(item[1]))
        return cls(
            ecosystem=ecosystem,
            constraints=tuple(constraints),
            raw=stripped,
        )

    def contains(self, version: str | None) -> bool | None:
        if version is None:
            return None
        if self.wildcard:
            return True
        for operator, operand in self.constraints:
            if operator in _EQUALITY_OPERATORS and compare_versions(version, operand) == 0:
                return True
        for operator, operand in self.constraints:
            if operator == "!=" and compare_versions(version, operand) == 0:
                return False
        bounds = [
            (operator, operand)
            for operator, operand in self.constraints
            if operator not in {"=", "!="}
        ]
        if not bounds:
            return not any(operator == "=" for operator, _ in self.constraints)
        if len(bounds) == 1:
            return _comparator_holds(version, bounds[0][0], bounds[0][1])
        total = len(bounds)
        for position in range(total - 1):
            current_op, current_version = bounds[position]
            next_op, next_version = bounds[position + 1]
            if (
                position == 0
                and current_op in {"<", "<="}
                and compare_versions(version, current_version) < 0
            ):
                return True
            if (
                position == total - 2
                and next_op in {">", ">="}
                and compare_versions(version, next_version) > 0
            ):
                return True
            if current_op in {">", ">="} and next_op in {"<", "<="}:
                if (
                    compare_versions(version, current_version) > 0
                    and compare_versions(version, next_version) < 0
                ):
                    return True
        return False


def _comparator_holds(version: str, operator: str, operand: str) -> bool:
    comparison = compare_versions(version, operand)
    if operator == "=":
        return comparison == 0
    if operator == "!=":
        return comparison != 0
    if operator == "<":
        return comparison < 0
    if operator == "<=":
        return comparison <= 0
    if operator == ">":
        return comparison > 0
    if operator == ">=":
        return comparison >= 0
    return False


@dataclass(frozen=True)
class Cpe:
    """A parsed CPE 2.3.0 formatted string (the 13-field form)."""

    part: str
    vendor: str
    product: str
    version: str

    def base_key(self) -> str:
        return f"cpe:2.3:{self.part}:{self.vendor.lower()}:{self.product.lower()}"

    def canonical(self) -> str:
        return f"cpe:2.3:{self.part}:{self.vendor}:{self.product}:{self.version}"


def parse_cpe(value: str | None) -> Cpe | None:
    """Parse a CPE 2.3.0 formatted string, returning ``None`` when invalid."""

    if not value or not isinstance(value, str):
        return None
    match = _CPE_RE.match(value.strip())
    if match is None:
        return None
    return Cpe(
        part=match.group("part"),
        vendor=match.group("vendor"),
        product=match.group("product"),
        version=match.group("version"),
    )


def cpe_base_key(value: str | None) -> str | None:
    parsed = parse_cpe(value)
    if parsed is None:
        return None
    return parsed.base_key()


def normalize_name(value: str | None) -> str | None:
    if not value:
        return None
    cleaned = value.strip().lower()
    return cleaned or None
