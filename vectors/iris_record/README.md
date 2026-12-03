<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Independent first-edition iris wire vectors

Python standard-library packing generates the synthetic IIR bytes. The records
reuse the [synthetic displayed images](../../docs/DISPLAYED_IMAGES.md#fixture-provenance).
Marker-only payloads test record identification without representing
validated image codecs or real biometric data. No private identities are included.

Run `python3 vectors/iris_record/generate.py --check` to reproduce all four
artifacts and their SHA256SUMS. Regeneration without `--check` replaces them.
The corpus contains 2,487 cases: complete property combinations, complete quality,
eye, transformation and depth byte domains, format codes, lengths, hierarchy,
rotation, optional metadata, raw layouts and local resource boundaries.
