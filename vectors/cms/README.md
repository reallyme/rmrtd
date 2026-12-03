<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Synthetic CMS verification fixtures

These public certificates, signed objects, direct CRLs and unsigned LDS hash
objects contain synthetic document groups and synthetic certificate names. No
private keys are retained. `sha256.json` binds every DER file and is checked by
the permanent tests. Certificate validity is 2024-01-01 through 2034-01-01; the
verification clock in tests is fixed independently of the host date.

`build_fixtures.py` is an independent Python DER/signature fixture producer using
`cryptography`. It writes public evidence only. Running it deliberately creates
new ephemeral issuer and signer keys, signatures, and a checksum manifest.

The matrix includes all five supported hashes with RSA PKCS#1 v1.5, ECDSA and
RSA-PSS, alternate PSS salt/MGF values, issuer/serial and SKI identifiers, both
historical SOD content OIDs and CardSecurity. Two matching-name CSCA certificates
have unrelated keys. CRLs cover good/revoked, stale/future/missing-next-update,
newer-list selection and unsupported delta evidence. These fixtures establish
parser/verification behavior for the selected profile, not real passport trust.
