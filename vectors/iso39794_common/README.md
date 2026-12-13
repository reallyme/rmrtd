<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Independent ISO39794 common-block vectors

These public synthetic fixtures are generated from the ISO/IEC 39794-1:2019
common ASN.1 schema and ICAO's 2023 application-profile Annex A.1. Their terms and
attribution are retained in `crates/core/ISO39794-SCHEMA-NOTICE.txt`.
`generate.py` constructs DER directly using Python's standard library.

Run `python3 vectors/iso39794_common/generate.py --check` to verify all bytes and
the SHA-256 manifest. Without `--check`, it deliberately regenerates the corpus.
The 5,872 cases give exact typed outcomes for version/registry bounds, optional
calendar/time fields, score and risk byte domains, five closed enum domains,
direct/fallback/future alternatives, full PAD metadata, duplicate/missing/ordered
fields, truncation, noncanonical values, malformed wrappers and bounded lists,
opaque data and nesting. Binary examples supply both ISO and ICAO PAD structures,
a version and a quality error. No fixture carries real passport data.

Rust tests read the retained corpus directly. A bounded sanitizer target additionally mutates these structures.
