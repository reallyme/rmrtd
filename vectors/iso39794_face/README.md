<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Independent ISO39794 face vectors

The retained ISO/IEC 39794-5:2019 and ICAO 2023 face ASN.1 modules are unmodified
public normative schemas. `schema_sources.json` pins their URLs and hashes.
They retain their own third-party terms rather than project license banners;
the full notice is also in `crates/core/ISO39794-FACE-SCHEMA-NOTICE.txt`.

`generate.py` uses those schema declarations, the common biometric vector
builder, and a public synthetic RGB image.
Run `python3 vectors/iso39794_face/generate.py --check` to verify all artifacts.

The 12,301 cases cover every assigned block, all numeric enum and boolean byte
domains, fallback/no-fallback distinctions, three profiles, Cartesian/texture and
MPEG/anthropometric choices, wide integers, optional states, malformed fields,
list/image/work budgets, every truncated full-record prefix and exact typed
outcomes. Primary/general/additional binary samples support independent DG2 and
inspection tests. All evidence is public synthetic data. This corpus validates
the documented record profile, not acquisition, pixel decoding or biometric matching.
