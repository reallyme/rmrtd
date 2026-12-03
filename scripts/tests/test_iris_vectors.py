# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Permanent synthetic IIR corpus and independent regeneration checks."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT=Path(__file__).resolve().parents[2]
VECTORS=ROOT/'vectors/iris_record'


class IrisVectorsTests(unittest.TestCase):
    def test_every_retained_artifact_has_an_exact_digest(self):
        rows=(VECTORS/'SHA256SUMS').read_text().splitlines()
        self.assertEqual(len(rows),4)
        for row in rows:
            digest,name=row.split('  ')
            self.assertEqual(hashlib.sha256((VECTORS/name).read_bytes()).hexdigest(),digest)

    def test_corpus_contains_complete_byte_domains_and_all_encodings(self):
        corpus=json.loads((VECTORS/'cases.json').read_text())
        self.assertEqual(corpus['data_class'],'public_synthetic_iris_records')
        rows=corpus['cases'];self.assertGreater(len(rows),2400)
        self.assertEqual(len({r['id']for r in rows}),len(rows))
        for prefix in ['quality','eye','transform','depth']:
            self.assertEqual({int(r['id'].removeprefix(prefix+'_'))for r in rows if r['id'].startswith(prefix+'_')and r['id'].removeprefix(prefix+'_').isdigit()},set(range(256)))
        for coordinate in ['rectilinear','polar']:
            prefix='properties_'+coordinate+'_'
            self.assertEqual({int(r['id'].removeprefix(prefix))for r in rows if r['id'].startswith(prefix)},set(range(512)))

    def test_independent_regeneration_matches_every_byte(self):
        result=subprocess.run([sys.executable,str(VECTORS/'generate.py'),'--check'],capture_output=True,text=True,timeout=30,check=False)
        self.assertEqual(result.returncode,0,'Iris fixture regeneration failed')
        self.assertEqual(result.stdout.strip(),'IRIS_VECTORS_MATCH')


if __name__=='__main__':unittest.main()
