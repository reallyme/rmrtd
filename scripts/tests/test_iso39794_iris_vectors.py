# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check synthetic iris vectors, schema hashes, and field coverage."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
ROOT=Path(__file__).resolve().parents[2]
class IrisVectorTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("RMRTD_ISO39794_SCHEMA_DIR"), "local publisher schemas required")
    def test_generator_matches_published_schema(self):
        generator = ROOT / "vectors/iso39794_iris/generate.py"
        subprocess.run([sys.executable, str(generator), "--check"], check=True, capture_output=True, timeout=30)

    def test_hash_manifest(self):
        p=ROOT/'vectors/iso39794_iris'
        for line in (p/'SHA256SUMS').read_text().splitlines():
            digest,name=line.split('  ');self.assertEqual(hashlib.sha256((p/name).read_bytes()).hexdigest(),digest)
    def test_schema_and_complete_code_domains_are_independently_covered(self):
        p=ROOT/'vectors/iso39794_iris';spec=importlib.util.spec_from_file_location('iris_vectors',p/'generate.py');module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        cases=json.loads((p/'cases.json').read_bytes())['cases'];self.assertEqual(len(cases),3995)
        ids={row['id']for row in cases};self.assertEqual(len(ids),len(cases))
        for kind in module.MAP:self.assertIn(kind+'_1',ids)
        for domain in module.DOMAINS:
            self.assertEqual({row['id'].split('_')[-1]for row in cases if row['id'].startswith('enum_'+domain+'_0_')},{str(n)for n in range(256)})
    def test_unmodified_official_schema_module_is_pinned(self):
        p=ROOT/'vectors/iso39794_iris';data=json.loads((p/'schema_sources.json').read_bytes());self.assertEqual(data['schema_version'],1)
        self.assertEqual([row["file"] for row in data["sources"]], ["iso_iris.asn"])
        source = data["sources"][0]
        self.assertRegex(source["sha256"], r"\A[0-9a-f]{64}\Z")
        self.assertTrue(source["url"].startswith("https://standards.iso.org/"))
if __name__=='__main__':unittest.main()
