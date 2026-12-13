<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# DG1 and machine-readable zones

DG1 contains one MRZ field (tag `5F1F`). RMRTD supports TD1, TD2, and TD3 in
DG1. The standalone MRZ reader also accepts MRV-A and MRV-B. Text input may
use LF or CRLF between lines. The parser validates field and composite check
digits, preserves optional fields, and handles TD1 and TD2 document-number
continuations. RMRTD accepts up to 22 document-number characters in TD1 and 14
in TD2. When a continuation boundary is ambiguous, it requires a unique valid
document-number check digit. Exact received DG1 bytes are available for SOD hashing.

Partial dates retain their unknown positions. Century selection and document
expiry depend on an explicit date policy. Issuer and nationality codes are
classified without making an issuer-trust decision.

The MRZ layouts and check digits are defined by ICAO Doc 9303
[Part 3](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p3_cons_en.pdf),
[Part 4](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p4_cons_en.pdf),
[Part 5](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p5_cons_en.pdf),
[Part 6](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p6_cons_en.pdf),
and [Part 7](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p7_cons_en.pdf).
DG1 framing is defined in section 4.7.1 of
[Part 10](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p10_cons_en.pdf).

The offline ISO alpha-3 list uses the [UN Statistics M49 ISO table](https://unstats.un.org/unsd/methodology/m49/overview/)
and [UNCTAD ISO correspondence](https://unctadstat.unctad.org/EN/Classifications/DimCountries_Transcode_Iso3166-1_UnctadStat.pdf)
for TWN. Registry updates require primary-source verification and an independent
fixture update. The [country-code fixture](../vectors/positive/mrz_iso_alpha3.txt)
records the date the list was checked.
