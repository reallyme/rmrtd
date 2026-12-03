# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Create or verify public synthetic certificates; never read deployment bundles."""
from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
from enum import Enum
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "crates/core/tests/fixtures/synthetic_truststore/current"
CERTIFICATES = (
    ROOT / "crates/core/tests/fixtures/test_cert.pem",
    ROOT / "crates/crypto/tests/fixtures/test_cert.pem",
)
LEGACY_SUBJECT = "/C=UT/O=RMRTD Synthetic/CN=Explicit Curve Test CA"


class FixtureErrorReason(Enum):
    IO = "FIXTURE_INPUT_UNAVAILABLE"
    TOOL = "FIXTURE_TOOL_FAILED"
    CONTENT = "FIXTURE_CONTENT_INVALID"


class FixtureError(Exception):
    def __init__(self, reason: FixtureErrorReason) -> None:
        self.reason = reason
        super().__init__(reason.value)


def command(arguments: list[str], data: bytes | None = None) -> bytes:
    result = subprocess.run(
        arguments, input=data, capture_output=True, check=False, timeout=30,
    )
    if result.returncode:
        raise FixtureError(FixtureErrorReason.TOOL)
    return result.stdout


def sample_files() -> dict[Path, bytes]:
    """Derive the loader layout from already retained synthetic CMS evidence."""
    base = ROOT / "vectors/cms"
    root = x509.load_der_x509_certificate((base / "csca.der").read_bytes())
    dsc = x509.load_der_x509_certificate((base / "rsa_dsc.der").read_bytes())
    crl = x509.load_der_x509_crl((base / "crl_good.der").read_bytes())
    authority = dsc.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier
    if authority is None or crl.next_update_utc is None or crl.issuer != dsc.issuer or len(crl) != 0:
        raise FixtureError(FixtureErrorReason.CONTENT)
    ski = dsc.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest.hex().upper()
    issuer = hashlib.sha256(dsc.issuer.public_bytes()).hexdigest().upper()
    dsc_path = f"dsc/by_ski/{ski}.pem"
    crl_path = f"crl/by_issuer/{issuer}.pem"
    index = (
        "# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited\n"
        "# SPDX-License-Identifier: MIT OR Apache-2.0\n"
        "schema_version: 1\n"
        f'document_signers {{ subject_key_identifier_hex: "{ski}" '
        f'paths {{ relative_path: "{dsc_path}" }} }}\n'
        f'revocation_lists {{ issuer_sha256_hex: "{issuer}" path: "{crl_path}" }}\n'
        f'revoked_serials {{ issuer_sha256_hex: "{issuer}" }}\n'
    )
    return {
        SAMPLE / "masterList.pem": root.public_bytes(serialization.Encoding.PEM),
        SAMPLE / dsc_path: dsc.public_bytes(serialization.Encoding.PEM),
        SAMPLE / crl_path: crl.public_bytes(serialization.Encoding.PEM),
        SAMPLE / "index/truststore-v1.txtpb": index.encode("ascii"),
    }


def generate_legacy_certificate() -> bytes:
    # Send disposable fixture key bytes directly between OpenSSL processes;
    # they never enter Python-owned buffers or a filesystem artifact.
    with subprocess.Popen([
        "openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
        "group:brainpoolP256r1", "-pkeyopt", "ec_param_enc:explicit",
    ], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as producer:
        if producer.stdout is None:
            raise FixtureError(FixtureErrorReason.TOOL)
        try:
            certificate = subprocess.run([
                "openssl", "req", "-new", "-x509", "-key", "/dev/stdin", "-sha1",
                "-set_serial", "901", "-subj", LEGACY_SUBJECT,
                "-not_before", "20240101000000Z", "-not_after", "20340101000000Z",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-addext", "subjectKeyIdentifier=hash",
                "-addext", "authorityKeyIdentifier=keyid:always",
            ], stdin=producer.stdout, capture_output=True, timeout=30, check=False)
            producer.stdout.close()
            if producer.wait(timeout=30) or certificate.returncode:
                raise FixtureError(FixtureErrorReason.TOOL)
            return certificate.stdout
        finally:
            producer.stdout.close()
            if producer.poll() is None:
                producer.kill()
                producer.wait()


def verify_legacy_certificate(data: bytes) -> None:
    certificate = x509.load_pem_x509_certificate(data)
    expected = x509.Name([
        x509.NameAttribute(x509.NameOID.COUNTRY_NAME, "UT"),
        x509.NameAttribute(x509.NameOID.ORGANIZATION_NAME, "RMRTD Synthetic"),
        x509.NameAttribute(x509.NameOID.COMMON_NAME, "Explicit Curve Test CA"),
    ])
    if (certificate.subject != expected or certificate.issuer != expected
            or certificate.signature_algorithm_oid.dotted_string != "1.2.840.10045.4.1"):
        raise FixtureError(FixtureErrorReason.CONTENT)
    public = command(["openssl", "x509", "-pubkey", "-noout"], data)
    text = command(["openssl", "pkey", "-pubin", "-text_pub", "-noout"], public)
    if b"Field Type: prime-field" not in text:
        raise FixtureError(FixtureErrorReason.CONTENT)
    # Normalize the standard explicit domain with the independent OpenSSL tool
    # before the Python verifier, which accepts this Brainpool curve by name.
    named = command(["openssl", "ec", "-pubin", "-param_enc", "named_curve"], public)
    key = serialization.load_pem_public_key(named)
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "brainpoolP256r1":
        raise FixtureError(FixtureErrorReason.CONTENT)
    try:
        key.verify(certificate.signature, certificate.tbs_certificate_bytes, ec.ECDSA(hashes.SHA1()))
    except InvalidSignature:
        raise FixtureError(FixtureErrorReason.CONTENT) from None


def execute(check: bool) -> None:
    files = sample_files()
    if check:
        for path, expected in files.items():
            if path.read_bytes() != expected:
                raise FixtureError(FixtureErrorReason.CONTENT)
        data = CERTIFICATES[0].read_bytes()
        if CERTIFICATES[1].read_bytes() != data:
            raise FixtureError(FixtureErrorReason.CONTENT)
        verify_legacy_certificate(data)
        expected_pem = {path for path in files if path.suffix == ".pem"} | set(CERTIFICATES)
        observed_pem = set()
        for crate in ["core", "crypto"]:
            observed_pem.update((ROOT / "crates" / crate / "tests/fixtures").rglob("*.pem"))
        if observed_pem != expected_pem:
            raise FixtureError(FixtureErrorReason.CONTENT)
        return
    data = generate_legacy_certificate()
    verify_legacy_certificate(data)
    files.update({path: data for path in CERTIFICATES})
    for path, value in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    try:
        execute(args.check)
    except FixtureError as error:
        print(error.reason.value, file=sys.stderr)
        return 1
    except (ValueError, InvalidSignature, UnsupportedAlgorithm, x509.ExtensionNotFound):
        print(FixtureErrorReason.CONTENT.value, file=sys.stderr)
        return 1
    except (OSError, subprocess.TimeoutExpired):
        print(FixtureErrorReason.IO.value, file=sys.stderr)
        return 1
    print("SYNTHETIC_CERTIFICATE_FIXTURES_VALID" if args.check else "SYNTHETIC_CERTIFICATE_FIXTURES_WRITTEN")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
