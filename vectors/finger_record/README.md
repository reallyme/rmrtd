<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Retained first-edition FIR fixtures

These fixtures contain public synthetic data.
They describe record metadata and encoded evidence. The small WSQ-tagged payload
is deliberately identifiable synthetic evidence, not a decodable fingerprint.

`generate.py` independently constructs ISO/IEC 19794-4:2005 general/image headers
using Python integer encoding and `struct`. It constructs CBEFF/DG3 envelopes
directly and creates a two-pixel-square grayscale PNG with standard-library zlib.
JPEG and JPEG2000 cases reuse the attributed, retained synthetic grayscale fixtures
in `vectors/positive`. No Rust output supplies expected bytes or field values.

`cases.json` has 2,232 cases: all 256 values for eight single-byte metadata fields,
six encodings, raw depths 1–16, exact lengths, truncations, reserved fields,
resolution/dimension limits, malformed codes and complete/inconsistent view sets.
`single_fir.bin` seeds record tests and fuzzing. `two_finger_dg3.bin` and
`empty_dg3.bin` exercise populated and empty/issuer-data DG3 envelopes.
`SHA256SUMS` pins all four data artifacts.

```sh
python3 vectors/finger_record/generate.py --check
```

The [DG3 guide](../../docs/DG3.md) distinguishes record validation,
explicit image inspection, pixel decoding, physical acquisition and biometric
matching. Fixtures with recognized compressed payloads establish no decoding,
certification, real finger location, read permission or holder claim.
