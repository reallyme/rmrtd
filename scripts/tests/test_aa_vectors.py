# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Retained fixture integrity and independent standards-example checks."""
import hashlib
import json
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[2]/'vectors/active_authentication'


class AaVectorsTests(unittest.TestCase):
    def test_all_public_fixture_bytes_match_the_reviewed_manifest(self):
        manifest=json.loads((ROOT/'sha256.json').read_text())
        self.assertEqual(set(manifest),{'cases.json','ecdsa_edges.json','protected.json','icao_appendix_f.json','csca.der','sod_rsa.der','sod_ec.der','rsa_2048_dg15.der'})
        for name,digest in manifest.items():self.assertEqual(hashlib.sha256((ROOT/name).read_bytes()).hexdigest(),digest,name)
    def test_independent_matrix_retains_all_supported_key_and_hash_boundaries(self):
        corpus=json.loads((ROOT/'cases.json').read_text());rows=corpus['cases']
        self.assertEqual(corpus['data_class'],'public_synthetic_aa_vectors');self.assertEqual(len(rows),185);self.assertEqual(len({row['id']for row in rows}),185)
        rsa=[row for row in rows if row['kind']=='rsa'and row['valid']]
        self.assertEqual({row['bits']for row in rsa},{1024,1536,1792,1848,2048,3072,4096,8192})
        for row in rsa:
            self.assertEqual(len(bytes.fromhex(row['signature'])),row['bits']//8)
            recovered=bytes.fromhex(row['representative']);self.assertEqual(recovered[0],0x6a)
            trailer=1 if row['digest']=='sha1'else 2;size=hashlib.new(row['digest']).digest_size
            self.assertEqual(hashlib.new(row['digest'],recovered[1:-size-trailer]+bytes.fromhex(row['nonce'])).digest(),recovered[-size-trailer:-trailer])
    def test_paired_ec_and_protected_channels_have_complete_coverage(self):
        rows=json.loads((ROOT/'ecdsa_edges.json').read_text());self.assertEqual(len(rows),22)
        self.assertTrue(all(row['valid']and row['kind']=='ec'for row in rows))
        protected=json.loads((ROOT/'protected.json').read_text());self.assertEqual({row['suite']for row in protected['cases']},{0,1,2,3})
        for row in protected['cases']:
            self.assertTrue(row['response'].endswith('9000'));self.assertTrue(row['denied'].endswith('9000'))
    def test_icao_appendix_f_digest_and_message_representative(self):
        row=json.loads((ROOT/'icao_appendix_f.json').read_text());m1=bytes.fromhex(row['m1']);nonce=bytes.fromhex(row['nonce'])
        digest=hashlib.sha1(m1+nonce).digest();self.assertEqual(digest.hex(),row['digest']);self.assertEqual(b'\x6a'+m1+digest+b'\xbc',bytes.fromhex(row['representative']))
        self.assertEqual(len(m1),106);self.assertEqual(row['command'],'0088000008'+row['nonce']+'00')


if __name__=='__main__':unittest.main()
