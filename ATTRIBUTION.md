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

This software makes use of schemas from ISO/IEC 39794-1, ISO/IEC 39794-4,
ISO/IEC 39794-5 and ISO/IEC 39794-6 within the modifications permitted by the
relevant standards. Schema copyright, conditions and disclaimers are retained in
[the common notice](crates/core/ISO39794-SCHEMA-NOTICE.txt),
[the fingerprint notice](crates/core/ISO39794-FINGER-SCHEMA-NOTICE.txt),
[the face notice](crates/core/ISO39794-FACE-SCHEMA-NOTICE.txt) and
[the iris notice](crates/core/ISO39794-IRIS-SCHEMA-NOTICE.txt).
Unmodified retained modules keep their original notices and terms; their download
URLs and hashes are recorded with the vector directories. Those modules
and notices are explicit exceptions to the project-owned source SPDX rule.
