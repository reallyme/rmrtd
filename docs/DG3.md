<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# DG3 fingerprint records

DG3 uses the [biometric container](BIOMETRIC_CONTAINERS.md) for fingerprint
data. RMRTD supports first-edition ISO/IEC 19794-4 FIR records and the selected
ISO/IEC 39794-4 profile. Each populated first-edition template carries one
fingerprint image, with a subtype consistent with the record. Empty groups
may carry issuer data. The parser keeps original template order and received
bytes.

The standalone parsers also check representation counts, metadata, and image
boundaries. Recognizing an encoded payload does not decode it or establish
capture quality. Access authorization is a separate protocol decision.

See [ICAO Doc 9303 Part 10, section 4.7.3](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p10_cons_en.pdf),
[ISO/IEC 19794-4:2005](https://www.iso.org/standard/38748.html), and the
[ISO/IEC 39794-4 amended schema](https://standards.iso.org/iso-iec/39794/-4/ed-1/en/amd/1/iso-iec-39794-4-ed-1-v2.asn).
The [FIR fixtures](../vectors/finger_record/README.md) and
[modern fingerprint fixtures](../vectors/iso39794_finger/README.md) can be
reconstructed independently.
