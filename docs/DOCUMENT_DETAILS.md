<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# DG11 and DG12 additional details

DG11 contains additional personal details. DG12 contains additional document
details. RMRTD checks declared tags against the received fields, validates
text and date encodings, and preserves binary evidence for separate inspection.
Missing fields, empty values, and unsupported tags receive distinct handling
under the schema or parser policy. The parsed value retains exact received bytes
for passive authentication.

See [ICAO Doc 9303 Part 10, sections 4.7.11–4.7.12](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p10_cons_en.pdf)
and the [additional-details tests](../crates/core/tests/test_additional_details_tests.rs).
