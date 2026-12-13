<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Standards and implemented profiles

[ICAO Doc 9303, Eighth Edition (2021)](https://www.icao.int/publications/doc-series/doc-9303)
is the baseline. The ICAO links below use the consolidated texts. The
sections and profiles identify the portions used by rMRTD. The
[coverage tables](README.md#coverage) and [conformance map](conformance/ICAO_BSI_CONTROL_MAPPING.md)
link to implementation details and retained evidence.

## Document formats and security protocols

| Reference | Section | Implemented profile |
| --- | --- | --- |
| ICAO Doc 9303 [Part 3](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p3_cons_en.pdf) | §4, including §4.9 | Common MRZ fields, character rules, and check digits |
| ICAO Doc 9303 [Part 4](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p4_cons_en.pdf), [Part 5](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p5_cons_en.pdf), and [Part 6](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p6_cons_en.pdf) | §4.2.2 in each part | TD3, TD1, and TD2 MRZ layouts, respectively. [DG1 and MRZ](docs/DG1.md) |
| ICAO Doc 9303 [Part 10](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p10_cons_en.pdf), Amendment 1 (2024) consolidated text | §§4.6–4.7 | LDS1 EF.COM, EF.SOD, and the implemented data groups. Received bytes are preserved for digest verification. [LDS files](docs/LDS.md) |
| ICAO Doc 9303 [Part 11](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p11_cons_en.pdf), Amendment 1 (2024) consolidated text | §§4.3–4.4, 5, 6.1–6.2, 7.1, 9.2, and 9.8 | BAC, selected PACE GM/IM/CAM suites, Passive Authentication, AA, CA v1, the selected passport TA profile, SecurityInfos, and 3DES/AES secure messaging. [Chip protocols](docs/CHIP_PROTOCOLS.md) |
| ICAO Doc 9303 [Part 12](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p12_cons_en.pdf), Amendment 1 consolidated text | §§6.1 and 7.1 | Document signer trust paths and authenticated CRLs under the eMRTD PKI profile. The application supplies trust anchors and revocation material. [Passive authentication](docs/PASSIVE_AUTHENTICATION.md) |
| [BSI TR-03110 Part 1 v2.20](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03110/BSI_TR-03110_Part-1_V2-2.pdf?__blob=publicationFile#page=1) and [Part 3 v2.21](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03110/BSI_TR-03110_Part-3-V2_2.pdf?__blob=publicationFile&v=1#page=1) | Part 1 §§3.4–3.5 and Part 3 Appendix C | Passport EAC v1, including CA v1, TA v1, card-verifiable certificates, and inspection-system access rights. The implementation scope is the passport inspection workflow. |
| [ISO/IEC 7816-4:2020](https://www.iso.org/standard/77180.html) | Command/response APDUs, file commands, and secure messaging as used by the passport profile | Short and extended APDU framing, selected file-access commands, and protected command/response processing. The application supplies the physical transport. |
| [ITU-T X.690 (02/2021)](https://www.itu.int/rec/T-REC-X.690/en) | §§8, 10, and 11 | BER and DER rules used by the supported schemas, including definite lengths, integer encoding, and DER SET OF ordering. |
| [RFC 5652](https://www.rfc-editor.org/rfc/rfc5652#section-5) and [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280#section-4) | RFC 5652 §5 and RFC 5280 §§4–6 | CMS SignedData, X.509 certificates and CRLs, and provider-backed path validation as used by the eMRTD profiles. [Verifier outcomes](docs/PASSIVE_AUTHENTICATION.md) |

## Biometric records

The profiles below cover binary record framing, supported metadata, and
preservation of encoded image payloads. Pixel decoding, capture quality,
biometric matching, and holder verification require separate application
capabilities. See the [shared biometric container rules](docs/BIOMETRIC_CONTAINERS.md).

| Data group and ICAO LDS section | ISO/IEC 19794 profile | ISO/IEC 39794 profile |
| --- | --- | --- |
| [DG2 face](docs/DG2.md), Part 10 §4.7.2 | [19794-5:2005](https://www.iso.org/standard/38749.html), first-edition FAC records | [39794-5:2019](https://www.iso.org/standard/72156.html) and the [ICAO eMRTD Application Profile v1.00 (August 2023)](https://www.icao.int/sites/default/files/TRIP/Publications/ICAO-TR-39794-5-eMRTD-Application-Profile.pdf). Selected general, primary, and additional face records. [Schema sources and fixtures](vectors/iso39794_face/README.md) |
| [DG3 fingerprints](docs/DG3.md), Part 10 §4.7.3 | [19794-4:2005](https://www.iso.org/standard/38748.html), first-edition FIR records with one fingerprint image per populated LDS template | [39794-4:2019](https://www.iso.org/standard/72155.html) and [Amendment 1:2023](https://www.iso.org/standard/84623.html). Selected binary records using the amended ASN.1 module. [Schema sources and fixtures](vectors/iso39794_finger/README.md) |
| [DG4 iris](docs/DG4.md), Part 10 §4.7.4 | [19794-6:2005](https://www.iso.org/standard/38750.html), first-edition IIR rectilinear and polar profiles | [39794-6:2021](https://www.iso.org/standard/78017.html), selected binary records from Annex A.1. [Schema sources and fixtures](vectors/iso39794_iris/README.md) |
