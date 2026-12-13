<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Passive authentication

Verify the SOD signature and validate the document signer's certificate under the
application's trust and revocation policy. Compare each required data group's
exact received bytes with its signed digest. When present, COM must agree with the
signed inventory. The trust anchors and evaluation time are explicit inputs to
verification.

Parsing a SOD, verifying its signature, and accepting the issuer's trust path
produce distinct results. An application must evaluate document freshness and
holder evidence separately. See [server integration](../SERVER-CHECKS.md) for
the verifier's responsibilities.

See [ICAO Doc 9303 Part 10, section 4.6.2](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p10_cons_en.pdf),
[ICAO Doc 9303 Part 12](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p12_cons_en.pdf),
[RFC 5652](https://www.rfc-editor.org/rfc/rfc5652), and
[RFC 5280](https://www.rfc-editor.org/rfc/rfc5280).
The [CMS fixtures](../vectors/cms/README.md) cover signature and revocation cases.
