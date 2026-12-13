<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Mobile scan and read fixtures

`scan-report-v1.pb` contains synthetic verifier statuses only. It provides a
fixed protobuf byte fixture for Rust, Swift and Kotlin. The DG hashes failed
while structure, signature and issuer each passed. DG14 and DG15 keys are
absent, the active authentication algorithm is unsupported, and the error
is an integrity failure.

`android-evidence-v1.pb` uses an 88-byte repeated-character MRZ placeholder,
short byte patterns for portrait, signer, and CMS fields, and a synthetic scan
report. `android-failure-v1.pb` describes a denied SELECT with a transport
failure. The [Android wire tests](../../crates/proto-codec/tests/test_android_contract.rs)
check the fields and require byte-exact round trips for both fixtures.
