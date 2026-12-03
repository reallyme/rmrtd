<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Mobile scan verdict fixture

`scan-report-v1.pb` contains synthetic verifier statuses only. It provides a
fixed protobuf byte fixture for Rust, Swift and Kotlin. The DG hashes failed
while structure, signature and issuer each passed. DG14 and DG15 keys are
absent, the active authentication algorithm is unsupported, and the error
is an integrity failure.
