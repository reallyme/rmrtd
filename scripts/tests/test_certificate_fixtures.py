# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Keep parser fixtures synthetic, attributable and independent of deployment data."""
from __future__ import annotations

import base64
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from generate_certificate_fixtures import (
    CERTIFICATES, SAMPLE, FixtureError, FixtureErrorReason, command, execute,
    verify_legacy_certificate,
)


class CertificateFixtureTests(unittest.TestCase):
    def test_all_pem_fixtures_have_the_declared_synthetic_provenance(self) -> None:
        execute(check=True)

    def test_synthetic_chain_verifies_at_the_frozen_fixture_clock(self) -> None:
        dsc = next((SAMPLE / "dsc/by_ski").glob("*.pem"))
        result = command([
            "openssl", "verify", "-attime", "1783036800",
            "-CAfile", str(SAMPLE / "masterList.pem"), str(dsc),
        ])
        self.assertTrue(result.rstrip().endswith(b": OK"))

    def test_legacy_certificate_rejects_a_modified_signature(self) -> None:
        pem = CERTIFICATES[0].read_bytes()
        encoded = b"".join(pem.splitlines()[1:-1])
        der = bytearray(base64.b64decode(encoded, validate=True))
        der[-1] ^= 1
        modified = b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der)
        modified += b"-----END CERTIFICATE-----\n"
        with self.assertRaises(FixtureError) as raised:
            verify_legacy_certificate(modified)
        self.assertIs(raised.exception.reason, FixtureErrorReason.CONTENT)


if __name__ == "__main__":
    unittest.main()
