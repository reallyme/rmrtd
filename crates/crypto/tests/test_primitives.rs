// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]
#[cfg(feature = "host-crypto")]
#[path = "primitives/test_groups.rs"]
mod groups;
#[path = "primitives/test_kdf.rs"]
mod kdf;
#[path = "primitives/test_recovery.rs"]
mod recovery;
#[path = "primitives/test_representation.rs"]
mod representation;

#[path = "primitives/test_symmetric.rs"]
mod symmetric;

#[path = "primitives/test_public_key.rs"]
mod public_key;

#[path = "primitives/test_cose_signature.rs"]
mod cose_signature;

#[path = "primitives/test_software_verification.rs"]
mod software_verification;
