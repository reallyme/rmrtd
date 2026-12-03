# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Permanent independent common-block vector checks."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "vectors/iso39794_common"


class CommonVectorsTests(unittest.TestCase):
    def test_artifact_digests(self):
        rows = (VECTORS / "SHA256SUMS").read_text().splitlines()
        self.assertEqual(len(rows), 5)
        for row in rows:
            digest, name = row.split("  ")
            self.assertEqual(hashlib.sha256((VECTORS / name).read_bytes()).hexdigest(), digest)

    def test_independent_regeneration(self):
        result = subprocess.run(
            [sys.executable, str(VECTORS / "generate.py"), "--check"],
            capture_output=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(result.returncode, 0, "Common biometric fixture regeneration failed")

    def test_complete_domains_and_profile_presence(self):
        rows = json.loads((VECTORS / "cases.json").read_text())["cases"]
        self.assertEqual(len(rows), 5872)
        self.assertEqual(len({r["id"] for r in rows}), len(rows))
        for domain in ["error", "decision", "context", "supervision", "criteria"]:
            for ext in [0, 1]:
                prefix = f"choice_{domain}_{ext}_"
                self.assertEqual(
                    {int(r["id"].removeprefix(prefix)) for r in rows if r["id"].startswith(prefix)},
                    set(range(256)),
                )


if __name__ == "__main__":
    unittest.main()
