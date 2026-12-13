<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Retained Chip Authentication fixtures

All identities, certificate keys, agreement scalars and transport responses are
synthetic public test material. No production/private passport keys are retained.

`generate.py` computes finite-field agreement with Python integers and EC agreement
with independent affine arithmetic over the retained standard-domain fixtures.
The 160 cases cover ten groups, four cipher suites, PKCS#3/X9.42 DH, named/explicit
EC keys and a leading-zero shared-secret case for every group. OpenSSL supplies
independent block cipher and MAC operations for seventy-six protected restart and
confirmation transcripts, covering every old/new cipher-suite combination. The generator preserves full-width agreement secrets
and applies explicit odd parity to expanded two-key 3DES keys.

The issuer fixtures contain synthetic CSCA/DSC certificates and signed LDS objects
binding exact DG14 bytes. Their private signing keys exist only while refreshing
fixtures and are not retained. `dg14_ec.der` seeds bounded parser/state fuzzing.
`SHA256SUMS` pins the retained corpus.

Run `python3 vectors/chip_authentication/generate.py --check` to reproduce the
arithmetic and wire corpus. Refreshing without `--check` also creates new issuer
certificates and signatures, so it intentionally changes those binary fixtures.
