<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# DG4 iris records

DG4 uses the [biometric container](BIOMETRIC_CONTAINERS.md) for iris data.
RMRTD supports first-edition ISO/IEC 19794-6 IIR records and selected ISO/IEC
39794-6 records. The outer format identifier selects the legacy rectilinear or
polar profile. Each populated DG4 template describes one eye. The parser checks
eye and subtype consistency and preserves issuer data for supported empty groups.

Image bytes, declared coordinates, and optional localisation and ranging metadata
are retained as evidence. Image inspection and biometric matching are separate
operations. Access authorization is enforced by the reader's protocol and policy.

See [ICAO Doc 9303 Part 10, section 4.7.4](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p10_cons_en.pdf),
[ISO/IEC 19794-6:2005](https://www.iso.org/standard/38750.html), the
[legacy iris fixtures](../vectors/iris_record/README.md), and the
[modern iris fixtures](../vectors/iso39794_iris/README.md).
