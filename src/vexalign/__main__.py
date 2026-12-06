# vexalign — SBOM/VEX consistency oracle
# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Allow ``python -m vexalign``."""

from __future__ import annotations

from .cli import entrypoint

if __name__ == "__main__":
    entrypoint()
