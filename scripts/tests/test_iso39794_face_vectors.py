# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check synthetic face vectors, schema hashes, and field coverage."""

import hashlib, importlib.util, json, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class FaceVectorTests(unittest.TestCase):
    def test_generator_and_digest_manifest(self):
        p = ROOT / "vectors/iso39794_face"
        subprocess.run(
            [sys.executable, str(p / "generate.py"), "--check"], check=True, capture_output=True
        )
        for line in (p / "SHA256SUMS").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((p / name).read_bytes()).hexdigest(), digest)

    def test_domain_and_schema_coverage(self):
        p = ROOT / "vectors/iso39794_face"
        spec = importlib.util.spec_from_file_location("face_vectors", p / "generate.py")
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        cases = json.loads((p / "cases.json").read_bytes())["cases"]
        self.assertEqual(len(cases), 12301)
        self.assertEqual(len({r["id"] for r in cases}), len(cases))
        for domain in m.DOMAINS:
            self.assertEqual(
                {
                    r["id"].split("_")[-1]
                    for r in cases
                    if r["id"].startswith("enum_" + domain + "_0_")
                },
                {str(n) for n in range(256)},
            )
        for kind in m.MAP:
            self.assertIn(kind + "_iso_1", {r["id"] for r in cases})

    def test_unmodified_primary_schema_sources_are_pinned(self):
        p = ROOT / "vectors/iso39794_face"
        data = json.loads((p / "schema_sources.json").read_bytes())
        self.assertEqual(set(data), {"iso_face.asn", "icao_face.asn"})
        for name, row in data.items():
            self.assertEqual(hashlib.sha256((p / name).read_bytes()).hexdigest(), row["sha256"])
            self.assertIn("ISO/IEC", (p / name).read_text())


if __name__ == "__main__":
    unittest.main()
