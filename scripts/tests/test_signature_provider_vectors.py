# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check public signature fixtures across supported curves and digests."""

import hashlib, json, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class SignatureProviderVectors(unittest.TestCase):
    def test_independent_answers_and_hash_manifest(self):
        p = ROOT / "vectors/signature_provider"
        subprocess.run(
            [sys.executable, str(p / "generate.py"), "--check"], check=True, capture_output=True
        )
        for line in (p / "SHA256SUMS").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((p / name).read_bytes()).hexdigest(), digest)

    def test_all_curve_hash_pairs_and_domain_forms_are_retained(self):
        data = json.loads((ROOT / "vectors/signature_provider/cases.json").read_text())
        self.assertEqual(len(data["keys"]), 7)
        self.assertEqual(len(data["cases"]), 21)
        self.assertEqual(
            {(r["group"], r["digest"]) for r in data["cases"]},
            {(g, h) for g in range(12, 19) for h in ["sha256", "sha384", "sha512"]},
        )
        for key in data["keys"]:
            for name in ["named_hex", "explicit_hex", "no_cofactor_hex"]:
                self.assertTrue(bytes.fromhex(key[name]).startswith(b"0"))


if __name__ == "__main__":
    unittest.main()
