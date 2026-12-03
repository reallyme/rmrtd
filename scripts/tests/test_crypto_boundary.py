# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_crypto_boundary import portable_graph

class CryptoBoundaryTests(unittest.TestCase):
    def test_normal_graph(self):
        self.assertTrue(portable_graph('rmrtd-core v0.1.0\nrmrtd-crypto v0.1.0\nsha2 v0.11.1\n'))

    def test_host_dependencies_and_empty_graph_fail_closed(self):
        for dependency in ['openssl', 'openssl-sys', 'openssl-src']:
            self.assertFalse(portable_graph(f'rmrtd-core v0.1.0\n{dependency} v1.0.0 (*)\n'))
        self.assertFalse(portable_graph(''))
        self.assertFalse(portable_graph('sha2 v0.11.1'))

if __name__ == '__main__':
    unittest.main()
