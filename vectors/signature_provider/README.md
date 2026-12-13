<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Public signature-provider answers

These synthetic OpenSSL answers cover seven modern NIST/Brainpool curves, all
three SHA-256/384/512 selections, named/explicit/omitted-cofactor key encodings,
and complementary ECDSA `s` values. The message includes a zero octet and a
non-UTF-8 octet. Public fixture scalar 1 selects each standard generator; no private
key is retained. The generator and verifier use permanent fixture helpers only.

`generate.py --check` derives the public encodings independently and verifies all
42 signatures with OpenSSL, then checks retained artifacts and `SHA256SUMS`.
Running without `--check` deliberately refreshes randomized signatures. Rust tests
read `cases.json` directly. The three small binary
artifacts seed the dedicated sanitizer target.

Verification proves signature mathematics under the selected key, not issuer trust,
challenge freshness, possession during a live protocol, or passport validity.
