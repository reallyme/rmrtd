<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Synthetic certificate fixtures

All certificate and CRL PEM files in the core and crypto fixture directories are
synthetic public test evidence. They do not contain downloaded trust anchors,
passport-holder data or private keys, and do not establish real issuer trust.

`test_cert.pem` is a self-signed certificate with invented names, explicit
Brainpool P256 parameters and an ECDSA/SHA-1 signature. It exercises legacy
certificate parsing and metadata extraction. Its presence does not enable SHA-1
authentication or change the production algorithm policy. The crypto crate keeps
an identical copy for its independent wrapper tests.

`synthetic_truststore/current` uses the already retained `vectors/cms/csca.der`,
`rsa_dsc.der` and `crl_good.der` objects. The indexes are derived from those exact
objects, including issuer-name DER hashes, SKIs, artifact paths and
revoked serials. These inputs have synthetic names and a fixed verification clock.
The Rust truststore loader test reads the checked-in indexes directly and verifies
that the indexed DSC and CRL share an issuer with an empty revoked-serial list.

`issuance` contains a synthetic binary Protobuf issuance request and its exact claims and
fingerprint CBOR encodings, captured with a fixed date of 2026-07-03. The public
synthetic SOD and CSCA exercise the verifier over the same DG1, DG2, and DG15
bytes. The SOD is independently signed using the CMS fixture tooling. Its CSCA
also signs the current and revoking CRLs for the frozen verifier clock. The AA
challenge and signature use the retained `rsa_2048_sha256_b4` vector.

Run `python3 scripts/generate_certificate_fixtures.py --check` to verify this
provenance, the explicit-domain legacy signature and the closed set of PEM files.
The permanent Python tests independently verify the synthetic certificate chain
and reject a tampered legacy signature.

Install the hash-locked Python fixture tools with
`python3 -m pip install --require-hashes --only-binary=:all: -r scripts/requirements-fixtures.txt`.
CI uses Python 3.14; the lock supports CPython 3.11 and newer.

Regeneration without `--check` requires a Unix OpenSSL CLI supporting the `req`
`-not_before` and `-not_after` options. It creates a new disposable EC key
inside an OpenSSL process and pipes it directly to the certificate signer. No
private-key file or Python-owned key buffer is created. Regeneration changes the
legacy certificate bytes; review the resulting fixture diff and rerun the suites.

Deployment trust bundles remain outside version control in the ignored runtime
location. Product tests do not require those bundles or any external download.
