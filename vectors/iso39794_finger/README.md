<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Independent ISO39794 fingerprint fixtures

These permanent fixtures contain original synthetic metadata and synthetic images.
The generator uses the retained official amended ASN.1 declarations
and the independent common wire builder in `vectors/iso39794_common`.

`cases.json` contains 8,025 exact typed expectations. It covers every assigned
structure, complete closed code domains, amended ANSI/NIST fields, optional states,
comments, confidence, malformed canonical primitives, missing/order/duplicate fields,
list/byte/work limits, image identification and multi-image subtype aggregation.
`full.der`, `minimal.der`, `multi.der` and `left.der` provide complete records.
The JPEG2000 fixtures are the retained public synthetic two-by-two grayscale/RGB
samples. Other marker-only inputs exercise identification rather than codec validation.

`schema_sources.json` pins both unmodified official ISO/IEC 39794-4:2019 modules,
including Amendment 1's v2 module. Their original terms and disclaimer remain in
those files and `crates/core/ISO39794-FINGER-SCHEMA-NOTICE.txt`; they intentionally
have no project SPDX header. `SHA256SUMS` binds the generated artifacts.

```sh
python3 vectors/iso39794_finger/generate.py --check
```

See the [DG3 guide](../../docs/DG3.md) for supported fingerprint records.
