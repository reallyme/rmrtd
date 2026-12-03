# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Permanent tests use maintained workspace packages and fixture roots."""
from __future__ import annotations

import re
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class ProductTestBoundaryTests(unittest.TestCase):
    def test_workspace_members_stay_in_the_product_crates(self) -> None:
        with (ROOT / "Cargo.toml").open("rb") as stream:
            manifest = tomllib.load(stream)
        for member in manifest["workspace"]["members"]:
            self.assertTrue((ROOT / member).resolve().is_relative_to(ROOT / "crates"))

    def test_product_rust_fixtures_stay_in_permanent_roots(self) -> None:
        includes = re.compile(r'include_(?:str|bytes)!\s*\(\s*"([^"]+)"', re.MULTILINE)
        permanent_roots = (ROOT / "crates", ROOT / "vectors")
        for source in (ROOT / "crates").rglob("*.rs"):
            for relative in includes.findall(source.read_text(encoding="utf-8")):
                fixture = (source.parent / relative).resolve()
                self.assertTrue(
                    any(fixture.is_relative_to(root) for root in permanent_roots),
                    str(source.relative_to(ROOT)),
                )


if __name__ == "__main__":
    unittest.main()
