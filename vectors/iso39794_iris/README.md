<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Synthetic ISO39794 iris vectors

`schema_sources.json` records the publisher URL and SHA-256 hash for the
ISO/IEC 39794-6:2021 Annex A.1 module. See the [schema notices and local input
instructions](../../ATTRIBUTION.md#iso39794-schemas).

`generate.py` independently builds 3,995 tagged-schema cases and four retained
artifacts using the permanent common wire fixture builder and public synthetic
JPEG2000 samples. With the schema supplied locally, verify regeneration with
`python3 vectors/iso39794_iris/generate.py --check`.
All biometric payloads are synthetic.

These cases test metadata, framing and the documented local validation policy.
They do not certify image pixels, segmentation, physical acquisition or matching.
