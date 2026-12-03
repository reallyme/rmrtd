<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# DG14, DG15, and CardAccess

DG14 can contain SecurityInfos for chip authentication, access control, and
related protocol metadata. DG15 contains the public key used for Active
Authentication. CardAccess advertises access-control parameters before the
reader establishes a protected session.

RMRTD checks recognized identifiers, versions, parameter relationships, and
public-key encoding. Unknown SecurityInfos can be retained as opaque evidence.
Algorithm and domain policy are applied before protocol use. Use the authenticated
DG14 and DG15 bytes when binding a key to a document.

See [ICAO Doc 9303 Part 10](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p10_cons_en.pdf)
for LDS framing and [Part 11, sections 9.1–9.2 and 9.5](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p11_cons_en.pdf)
for SecurityInfos and domain parameters. The [SecurityInfos tests](../crates/core/tests/test_security_infos_tests.rs)
exercise metadata parsing and use policy.
