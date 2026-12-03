<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Synthetic ISO39794 iris vectors

The unmodified ISO/IEC 39794-6:2021 Annex A.1 schema is attributed to ISO/IEC;
its original conditions and disclaimer are retained in `iso_iris.asn` and the
core crate's `ISO39794-IRIS-SCHEMA-NOTICE.txt`. The schema and its download are
pinned by `schema_sources.json`.

`generate.py` independently builds 3,995 tagged-schema cases and four retained
artifacts using the permanent common wire fixture builder and public synthetic
JPEG2000 samples. Reproduce with `python3 vectors/iso39794_iris/generate.py --check`.
All biometric payloads are synthetic.

These cases test metadata, framing and the documented local validation policy.
They do not certify image pixels, segmentation, physical acquisition or matching.
