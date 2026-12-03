# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Permanent integrity and independent signature checks for synthetic TA data."""

from __future__ import annotations
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from cryptography.hazmat.primitives.asymmetric import ec, padding, utils

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "vectors/terminal_authentication"
spec = importlib.util.spec_from_file_location("retained_ta", DATA / "generate.py")
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


class TaVectors(unittest.TestCase):
    def test_manifest_pins_every_retained_artifact(self):
        names = set()
        for line in (DATA / "SHA256SUMS").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertNotIn(name, names)
            names.add(name)
            self.assertEqual(hashlib.sha256((DATA / name).read_bytes()).hexdigest(), digest)
        self.assertEqual(len(names), 12)
        self.assertEqual(
            names, {p.name for p in DATA.iterdir() if p.suffix in (".json", ".der", ".bin")}
        )

    def test_cvc_regeneration_is_independent_and_reproducible(self):
        cases = fixture.build()
        self.assertEqual(cases, json.loads((DATA / "cases.json").read_text()))
        self.assertEqual(
            fixture.chain_edges(cases["cases"]), json.loads((DATA / "chain_edges.json").read_text())
        )
        self.assertEqual(fixture.cvca(), json.loads((DATA / "cvca.json").read_text()))
        self.assertEqual(len(cases["cases"]), 65)

    def test_every_retained_terminal_signature_verifies_independently(self):
        corpus = json.loads((DATA / "protected.json").read_text())
        rows = json.loads((DATA / "cases.json").read_text())["cases"]
        keys = fixture.rsa_keys()
        self.assertEqual(len(corpus["cases"]), 114)
        for wire in corpus["cases"]:
            row = next(r for r in rows if r["id"] == wire["chain_case"])
            oid = bytes.fromhex(row["algorithm"])
            digest = fixture.HASHES[fixture.digest(oid)]()
            signature = bytes.fromhex(wire["signature"])
            message = bytes.fromhex(wire["message"])
            if row["domain"] is None:
                key = keys[3072 if "3072" in row["id"] else 2048].public_key()
                scheme = (
                    padding.PKCS1v15()
                    if oid[-1] in (1, 2, 5)
                    else padding.PSS(mgf=padding.MGF1(digest), salt_length=digest.digest_size)
                )
                key.verify(signature, message, scheme, digest)
            else:
                width = len(signature) // 2
                r = int.from_bytes(signature[:width], "big")
                s = int.from_bytes(signature[width:], "big")
                der = utils.encode_dss_signature(r, s)
                if row["domain"] == 14:
                    spki = fixture.ca.seq(
                        fixture.ca.seq(
                            fixture.ca.oid("1.2.840.10045.2.1"),
                            fixture.ca.oid(fixture.ca.NAMED[14]),
                        ),
                        fixture.tlv(3, b"\0" + fixture.point(14, 3)),
                    )
                    with tempfile.TemporaryDirectory(prefix="rmrtd-ta-check-") as directory:
                        path = Path(directory)
                        (path / "public.der").write_bytes(spki)
                        (path / "signature.der").write_bytes(der)
                        subprocess.run(
                            [
                                "openssl",
                                "dgst",
                                "-sha256",
                                "-verify",
                                str(path / "public.der"),
                                "-keyform",
                                "DER",
                                "-signature",
                                str(path / "signature.der"),
                            ],
                            input=message,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            check=True,
                        )
                else:
                    fixture.eckey(row["domain"], 3).public_key().verify(
                        der, message, ec.ECDSA(digest)
                    )

    def test_every_transcript_binds_identifier_nonce_and_latest_ca_compression(self):
        corpus = json.loads((DATA / "protected.json").read_text())
        agreements = json.loads((ROOT / "vectors/chip_authentication/cases.json").read_text())[
            "cases"
        ]
        identifiers = corpus["identifiers"]
        for row in corpus["cases"]:
            identifier = next(i for i in identifiers if i["id"] == row["identity"])
            agreement = next(a for a in agreements if a["id"] == row["ca_case"])
            self.assertEqual(
                row["message"],
                identifier["identifier"] + row["challenge"] + agreement["compressed"],
            )
            self.assertEqual(len(row["commands"]), len(row["responses"]))
            self.assertEqual(len(row["denied"]), len(row["commands"]))
            self.assertEqual(len(row["extra_data"]), len(row["commands"]))
            self.assertEqual(sum(c == "0084000008" for c in row["plain_commands"]), 1)


if __name__ == "__main__":
    unittest.main()
