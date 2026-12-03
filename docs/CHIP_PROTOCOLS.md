<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Chip access and authentication

- **Basic Access Control (BAC)** derives keys from the MRZ and establishes a
  two-key 3DES protected channel under the legacy BAC profile.
- **PACE** supports the selected Generic, Integrated, and Chip Authentication
  Mapping suites. The integrated-mapping implementation preserves nonce widths,
  reduces the complete expansion in the selected field, and requires an empty
  mapping response object before anonymous agreement.
- **Secure messaging** authenticates commands, responses, and status under the
  active session keys. The reader validates the response before exposing
  plaintext. An ambiguous transport result invalidates the session.
- **Active Authentication (AA)** verifies the chip's challenge response with the
  authenticated DG15 key and the applicable RSA or ECDSA profile.
- **Chip Authentication (CA)** uses an authenticated DG14 key and confirms the
  derived channel. The selected CA profile is version 1 and uses supported
  registered domains.
- **Terminal Authentication (TA)** checks card-verifiable certificate chains and
  effective access rights under the selected version 1 profile.

The core consumes an injected APDU transport. NFC hardware and platform lifecycle
are owned by the application. Algorithm selection, issuer trust, and
server-generated challenge binding remain explicit policy decisions.

See [ICAO Doc 9303 Part 11](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p11_cons_en.pdf),
[ICAO Doc 9303 Part 12](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p12_cons_en.pdf),
and [BSI TR-03110 Part 3](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03110/BSI_TR-03110_Part-3-V2_2.pdf?__blob=publicationFile&v=1).
The [test vectors](../vectors/README.md) and
[memory model](../SECURITY_MEMORY_MODEL.md) document test evidence and sensitive
ownership.

The PACE fixture generators can verify the retained transcripts and integrated
mapping boundary cases:

```sh
python3 scripts/pace_vectors/generate.py --check
python3 scripts/pace_vectors/derive_integrated.py --check
```
