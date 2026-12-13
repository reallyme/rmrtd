<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Test data and schema notices

## Conformance data

The optional BSI 2008 corpus comes from Germany's Federal Office for Information
Security (BSI) and contains specimen biometrics. Redistribution terms for the
exact files have not been verified. The public source and crate packages exclude
the corpus. Local copies remain subject to the terms under which they were obtained.

To run the optional regressions with a lawfully obtained copy, set
`RMRTD_BSI_FIXTURE_DIR` to its absolute directory and run
`cargo nextest run -p rmrtd-core --all-features --locked --run-ignored only -E 'test(bsi2008)'`.
The normal suite uses distributed synthetic fixtures.

## Public domain-parameter fixtures

`vectors/positive/security_standard_domains.json` contains public mathematical
parameters from the ICAO Doc 9303 Part 11 standardized-domain registry: the DH
and NIST EC groups in [RFC 5114](https://www.rfc-editor.org/rfc/rfc5114) and the
Brainpool curves in [RFC 5639](https://www.rfc-editor.org/rfc/rfc5639). The values
were exported with the host provider's explicit parameter commands. Generator
values serve as synthetic public keys; the fixture contains no private keys or
holder data. See [SecurityInfos](docs/SECURITY_INFOS.md) for validation scope.

## ISO39794 schemas

This software implements record formats defined by ISO/IEC 39794-1,
ISO/IEC 39794-4, ISO/IEC 39794-5 and ISO/IEC 39794-6, including the ICAO face
application profile. Schema copyright, conditions and disclaimers are retained in
[the common notice](crates/core/ISO39794-SCHEMA-NOTICE.txt),
[the fingerprint notice](crates/core/ISO39794-FINGER-SCHEMA-NOTICE.txt),
[the face notice](crates/core/ISO39794-FACE-SCHEMA-NOTICE.txt) and
[the iris notice](crates/core/ISO39794-IRIS-SCHEMA-NOTICE.txt).
The source and crate distributions include the implementation, independently
generated synthetic vectors where applicable, and attribution notices. The
publisher ASN.1 modules are local inputs to vector regeneration. For each profile,
use its `schema_sources.json` to obtain the modules from their publishers and
save them under the listed filenames in `.local/iso39794-schemas/`, or set
`RMRTD_ISO39794_SCHEMA_DIR` to your input directory. The generators check the
recorded SHA-256 hashes before using the files.
