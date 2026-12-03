<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Active Authentication fixtures

All keys, signatures and certificates in this directory are synthetic or public
standards examples. No private key is retained. Product tests read the fixtures
directly.

`cases.json` contains 185 independent cases. Python integer RSA operations cover
1024, 1536, 1792, 1848, 2048, 3072, 4096 and 8192 bits, all five allowed RSA
digests, and both B.4/B.6 signature forms. B.4 cases deliberately require the
complementary public representative. Deliberately invalid representatives cover
headers, trailers and digest contents. OpenSSL ECDSA cases cover eleven registered
prime domains, including the two 192-bit rejection cases, named/explicit parameters
and omitted optional cofactors. Hash selection and key sizes decide admissibility.

`ecdsa_edges.json` retains 22 complementary ECDSA `s` representatives, independently
verified by OpenSSL. `protected.json` has complete AA command/response bytes for
3DES and AES-128/192/256 channels, including authenticated denial responses.
`sod_rsa.der` and `sod_ec.der` authenticate the exact selected DG15/DG14 fixtures
under the synthetic `csca.der`. The evaluation time is 1783036800 Unix seconds.

`icao_appendix_f.json` transcribes ICAO Doc 9303 Part 11 Appendix F: challenge,
recovered message, digest, representative, command and signature. That appendix
does not supply the public modulus; its retained test covers recovery/digest and
command construction, while independent RSA fixtures exercise exponentiation.
The source URL and downloaded document SHA-256 are retained with the example.

Run `python3 vectors/active_authentication/generate.py` to refresh the entire
corpus and `sha256.json`. Refreshing replaces the synthetic RSA and issuer keys.
`generate_protected.py` and `generate_ecdsa_edges.py` also support `--check` to
verify the existing fixtures. The generators use Python cryptography and OpenSSL.
