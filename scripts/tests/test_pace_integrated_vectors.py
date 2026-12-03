# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Protect independent standardized IM coverage and stage-aware fuzz seeds."""
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/pace_vectors'))
from derive_integrated import FUZZ, TARGET, fuzz_fixtures
from generate import parameters


class IntegratedVectorTests(unittest.TestCase):
    def test_independent_zero_nonce_transcripts_cover_both_cases_for_every_profile(self):
        self.assertEqual({row[0] for row in parameters()}, {0, 1, 2, 12, 13, 14, 15, 16, 17, 18})
        self.assertEqual({row[0] for row in parameters(include_legacy_im=True)}, {0, 1, 2, 8, 9, 11, 12, 13, 14, 15, 16, 17, 18})
        source = json.loads(TARGET.read_text())
        rows = source['cases']
        profiles = {(domain, suite, kind) for domain in (0, 1, 2, 8, 9, 11, 12, 13, 14, 15, 16, 17, 18)
                    for suite in range(1, 5) for kind in ('zero_chip_nonce', 'zero_terminal_nonce')}
        observed = set()
        for row in rows:
            kind = 'zero_chip_nonce' if row['id'].endswith('zero_chip_nonce') else 'zero_terminal_nonce'
            suite = int(row['oid'][-2:], 16)
            self.assertNotEqual(row['domain'], 10)
            self.assertEqual(len(bytes.fromhex(row['entropy'][0])), (16, 16, 24, 32)[suite - 1])
            if kind == 'zero_terminal_nonce':
                self.assertEqual(set(bytes.fromhex(row['entropy'][0])), {0})
            self.assertEqual(row['responses'][2], '7c0282009000')
            observed.add((row['domain'], suite, kind))
        self.assertEqual(len(rows), len(profiles))
        self.assertEqual(observed, profiles)

    def test_binary_fuzz_stages_reproduce_complete_independent_transcripts(self):
        raw = FUZZ.read_bytes()
        self.assertEqual(raw, fuzz_fixtures())
        self.assertEqual(raw[:4], b'IM01')
        source = json.loads((ROOT / 'vectors/pace/synthetic_transcripts.json').read_text())
        position = 4
        count = 0
        for row in source['cases']:
            if '_im_' not in row['id']:
                continue
            self.assertEqual(raw[position:position + 2], bytes((row['domain'], int(row['oid'][-2:], 16))))
            position += 2
            for encoded in [*row['entropy'], *row['responses']]:
                length = int.from_bytes(raw[position:position + 2], 'big')
                position += 2
                self.assertEqual(raw[position:position + length], bytes.fromhex(encoded))
                position += length
            count += 1
        self.assertEqual(count, 52)
        self.assertEqual(position, len(raw))


if __name__ == '__main__':
    unittest.main()
