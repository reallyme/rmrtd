<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# DG2 face records

DG2 contains facial biometric records. RMRTD validates the
[biometric container](BIOMETRIC_CONTAINERS.md) and dispatches each template
according to its header and block tag. Legacy FAC records use the ISO/IEC
19794-5:2005 layout. Modern records use ISO/IEC 39794-5 with the ICAO profiles
for primary and additional records.

The FAC reader parses individual image blocks within the supplied data-block
boundary. Strict DG2 validation checks the declared FAC record length and
rejects trailing data within that boundary. Standalone read and inspection
APIs let callers examine length and metadata errors separately.
`read_dg2_portrait` borrows the primary image through that bounded reading path;
`validate_dg2` retains strict conformance checks. The original bytes remain
available for SOD hashing.

JPEG and JPEG2000 inspection checks supported framing and header fields such
as dimensions. Pixel decoding, image quality assessment, and face matching
require separate capabilities.

See [ICAO Doc 9303 Part 10, section 4.7.2](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p10_cons_en.pdf),
[ISO/IEC 19794-5:2005](https://www.iso.org/standard/38749.html), and the
[ICAO ISO/IEC 39794-5 eMRTD application profile](https://www.icao.int/sites/default/files/TRIP/Publications/ICAO-TR-39794-5-eMRTD-Application-Profile.pdf).
The [modern face fixtures](../vectors/iso39794_face/README.md) document schema
provenance and regeneration.
