# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Permanent integrity and coverage checks for public CA known answers."""

import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
DIRECTORY = ROOT / "vectors/chip_authentication"


class CaVectorTests(unittest.TestCase):
    def test_all_retained_artifacts_match_hash_manifest(self):
        names = set()
        for line in (DIRECTORY / "SHA256SUMS").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertNotIn(name, names)
            names.add(name)
            self.assertEqual(hashlib.sha256((DIRECTORY / name).read_bytes()).hexdigest(), digest)
        self.assertEqual(
            names,
            {
                "cases.json",
                "protected.json",
                "parameter_cases.json",
                "negated_ephemerals.json",
                "csca.der",
                "sod_d1.der",
                "sod_d13.der",
                "dg14_ec.der",
            },
        )

    def test_complete_group_suite_encoding_matrix_has_leading_zero_secrets(self):
        corpus = json.loads((DIRECTORY / "cases.json").read_text())
        self.assertEqual(corpus["data_class"], "public_synthetic_ca_vectors")
        rows = corpus["cases"]
        self.assertEqual(len(rows), 160)
        self.assertEqual({r["domain"] for r in rows}, {0, 1, 2, 12, 13, 14, 15, 16, 17, 18})
        self.assertEqual({r["suite"] for r in rows}, set(range(4)))
        for row in rows:
            if row["id"].endswith("leading_zero"):
                self.assertTrue(row["shared_secret"].startswith("00"))
            self.assertNotEqual(row["encryption"], row["authentication"])

    def test_protected_matrix_contains_negative_responses_and_both_command_modes(self):
        rows = json.loads((DIRECTORY / "protected.json").read_text())["cases"]
        self.assertEqual(len(rows), 76)
        self.assertEqual({r["mode"] for r in rows}, {"kat", "at"})
        self.assertEqual({r["wire"] for r in rows}, {"extended", "chained"})
        for row in rows:
            self.assertEqual(len(row["commands"]), len(row["responses"]))
            self.assertEqual(len(row["commands"]), len(row["denied_responses"]))
            self.assertNotEqual(row["confirmation_response"], row["old_key_confirmation"])


if __name__ == "__main__":
    unittest.main()
