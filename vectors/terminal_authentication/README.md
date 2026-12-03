<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Retained CVC and Terminal Authentication fixtures

These synthetic fixtures exercise certificate-chain validation and the protected
terminal exchange.

`cases.json` contains independently signed CVC chains for six registered prime EC
domains and the admitted RSA sizes, signature suites, reference profiles, role/rights
combinations and rollover paths. `chain_edges.json` contains signed invalid metadata,
mathematically invalid public keys and signature mutations. `cvca.json` covers the
fixed 36-byte EF.CVCA representation. `protected.json` binds complete protected TA
exchanges to retained CA transcripts and BAC/PACE chip identifiers.

All scalar and RSA factor values are public synthetic test material. The RSA
factors in `rsa_parameters.json` make regeneration reproducible; they must never
be used as real keys. No production private keys or captured passport data are
included. Scalar values 1, 2 and 3 distinguish the synthetic CVCA, DV and IS keys;
rollover fixtures use additional public scalars.

`generate.py` uses independent Python group arithmetic, cryptography/OpenSSL
signing and verification, and OpenSSL cipher/MAC operations. RSA-PSS fixtures use
reproducible public salts and are independently verified by OpenSSL. The P320
signatures are independently computed and verified through OpenSSL. The binary
fixtures seed parser, chain and protected-state fuzzing. `SHA256SUMS` pins all
twelve retained data artifacts.

```sh
python3 vectors/terminal_authentication/generate.py --check
python3 vectors/terminal_authentication/generate.py --component cvc --check
```

The CVC/TA profile and trust boundaries are documented in
[Chip access and authentication](../../docs/CHIP_PROTOCOLS.md). The fixtures follow ICAO Doc 9303
Parts 11 and 12, BSI TR-03110-3, and RFC 8017. The data sets include explicit
historical-policy cases; their presence does not enable legacy suites by default.
