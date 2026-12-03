# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Permanent fixture provenance and independent reconstruction checks."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT=Path(__file__).resolve().parents[2]
VECTORS=ROOT/'vectors/card_io'


class CardIoVectors(unittest.TestCase):
    def test_every_retained_artifact_has_an_exact_digest(self):
        remaining = {'cases.json', 'handoff.json'}
        rows = (VECTORS / 'SHA256SUMS').read_text().splitlines()
        for row in rows:
            digest, name = row.split('  ')
            self.assertIn(name, remaining)
            remaining.remove(name)
            self.assertEqual(hashlib.sha256((VECTORS / name).read_bytes()).hexdigest(), digest)
        self.assertEqual(remaining, set())

    def test_command_matrix_and_four_protected_suites_are_complete(self):
        corpus=json.loads((VECTORS/'cases.json').read_text())
        self.assertEqual(corpus['data_class'],'public_synthetic_card_io')
        self.assertEqual(len(corpus['encodings']),64)
        self.assertEqual({r['suite']for r in corpus['protected']},set(range(4)))
        for row in corpus['protected']:
            self.assertEqual(len(row['commands']),12)
            self.assertEqual(len(row['responses']),12)
            self.assertEqual(len(row['plain_commands']),12)
            self.assertEqual(len(row['plain_responses']),12)

    def test_handoff_preserves_real_ca_and_ta_test_material(self):
        handoff=json.loads((VECTORS/'handoff.json').read_text())
        self.assertEqual(handoff['data_class'],'public_synthetic_card_handoff')
        self.assertEqual(len(handoff['commands']),len(handoff['responses']))
        self.assertEqual(handoff['pace_id'],'matrix_12_gm_1')
        self.assertEqual(len(bytes.fromhex(handoff['ta_signature'])),64)

    def test_independent_openssl_reconstruction_is_reproducible(self):
        result=subprocess.run([sys.executable,str(VECTORS/'generate.py'),'--check'],capture_output=True,text=True,timeout=90,check=False)
        self.assertEqual(result.returncode,0,'Card I/O fixture regeneration failed')
        self.assertIn('CARD_IO_VECTORS_MATCH',result.stdout)


if __name__=='__main__':unittest.main()
