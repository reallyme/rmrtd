# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check synthetic fingerprint vectors, schema hashes, and field coverage."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
ROOT=Path(__file__).resolve().parents[2]
class FingerVectorTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("RMRTD_ISO39794_SCHEMA_DIR"), "local publisher schemas required")
    def test_generator_matches_published_schema(self):
        generator = ROOT / "vectors/iso39794_finger/generate.py"
        subprocess.run([sys.executable, str(generator), "--check"], check=True, capture_output=True, timeout=30)

    def test_hash_manifest(self):
        p=ROOT/'vectors/iso39794_finger'
        for line in (p/'SHA256SUMS').read_text().splitlines():
            digest,name=line.split('  ');self.assertEqual(hashlib.sha256((p/name).read_bytes()).hexdigest(),digest)
    def test_schema_and_complete_code_domains_are_independently_covered(self):
        p=ROOT/'vectors/iso39794_finger';spec=importlib.util.spec_from_file_location('finger_vectors',p/'generate.py');module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        cases=json.loads((p/'cases.json').read_bytes())['cases'];self.assertEqual(len(cases),8025)
        ids={row['id']for row in cases};self.assertEqual(len(ids),len(cases))
        for kind in module.MAP:self.assertIn(kind+'_1',ids)
        for domain in module.DOMAINS:
            self.assertEqual({row['id'].split('_')[-1]for row in cases if row['id'].startswith('enum_'+domain+'_0_')},{str(n)for n in range(1025 if domain=='position'else 256)})
        for domain in ['position','impression']:self.assertTrue(all(f'amended_{domain}_{n}'in ids for n in range(256)))
    def test_both_unmodified_official_schema_modules_are_pinned(self):
        p=ROOT/'vectors/iso39794_finger';data=json.loads((p/'schema_sources.json').read_bytes());self.assertEqual(data['schema_version'],1)
        self.assertEqual({row["file"] for row in data["sources"]}, {"iso_finger.asn", "iso_finger_amended.asn"})
        for row in data['sources']:
            self.assertRegex(row["sha256"], r"\A[0-9a-f]{64}\Z")
            self.assertTrue(row["url"].startswith("https://standards.iso.org/"))
if __name__=='__main__':unittest.main()
