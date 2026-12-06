# vexalign — SBOM/VEX consistency oracle
# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Exception types for vexalign."""

from __future__ import annotations


class VexalignError(Exception):
    """Base class for all vexalign errors."""


class InputError(VexalignError):
    """Raised when an input document cannot be read or parsed."""
