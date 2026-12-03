<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Biometric containers for DG2, DG3, and DG4

Each biometric information template (`7F60`) has a patron header (`A1`)
and a biometric data block. The header requires one two-byte Format Owner (`87`)
and one two-byte Format Type (`88`). A group may hold multiple templates where
the data-group profile permits them. Repeated header fields within one template
are rejected.

The header's format must agree with the data-block tag. First-edition ISO/IEC
19794 data uses `5F2E`. The ISO/IEC 39794 profile uses `7F2E`, with an `A1`
wrapper around the modality's application object. The container is consumed
exactly. Protected templates require a separate authenticated processing path.
RMRTD retains received encodings for SOD hash verification.

The tag, count, and format rules come from sections 4.5.6 and 4.7.2–4.7.4 of
[ICAO Doc 9303 Part 10](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p10_cons_en.pdf)
and the [ICAO ISO/IEC 39794 eMRTD application profile](https://www.icao.int/sites/default/files/TRIP/Publications/ICAO-TR-39794-5-eMRTD-Application-Profile.pdf).
The [IBIA registry](https://ibia.org/wp-content/uploads/2026/05/CBEFF_Registry-BDB_Format_Identifiers-20260504.pdf)
lists biometric data block format identifiers.

See [DG2 face records](DG2.md), [DG3 fingerprint records](DG3.md), and
[DG4 iris records](DG4.md) for record-level rules.
