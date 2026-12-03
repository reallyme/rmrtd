<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Logical Data Structure

The COM inventory describes LDS versions and available data groups. The SOD carries
the signed digest inventory. Applications choose which data groups are required
for their verification policy. If COM and SOD are both supplied, their inventories
must agree. Preserve exact received data-group bytes for digest verification.

RMRTD uses definite BER-TLV for LDS envelopes and strict DER for structures
that specify it. The BER reader accepts redundant definite length octets. Both
readers enforce declared lengths and reject trailing bytes when an exact object
is required. Input length, nesting, and child-count limits are RMRTD policy.

See the [data-group checklist](../DG_COMPLIANCE_CHECKLIST.md) for parser coverage
and [passive authentication](PASSIVE_AUTHENTICATION.md) for signature and trust
checks. LDS file identifiers, COM and SOD are defined by sections 3.6 and 4.6–4.7
of [ICAO Doc 9303 Part 10](https://www.icao.int/sites/default/files/publications/DocSeries/9303_p10_cons_en.pdf).
BER and DER rules are described in [ITU-T X.690](https://www.itu.int/rec/T-REC-X.690/en).
