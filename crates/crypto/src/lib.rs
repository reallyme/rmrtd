// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![deny(clippy::dbg_macro, clippy::print_stdout, clippy::print_stderr)]

#[cfg(feature = "host-crypto")]
#[path = "convert_openssl.rs"]
pub mod openssl_convert;
#[path = "compute_protocol_primitives.rs"]
pub mod protocol_primitives;
#[path = "parse_x509.rs"]
pub mod x509;

#[path = "verify_active_authentication.rs"]
pub mod active_authentication;
#[path = "encrypt_aead.rs"]
pub mod aead;
#[path = "generate_random.rs"]
pub mod random;
pub use crypto_constant_time::{ct_eq, ct_eq_fixed, require_ct_eq};
#[path = "encode.rs"]
pub mod encoding;

#[path = "define_primitives.rs"]
pub mod primitives;

#[cfg(feature = "host-crypto")]
#[path = "verify_x509.rs"]
pub mod x509_path;
pub use crypto_core::CryptoErrorReason;
pub use shared_crypto::{key_random, prime_groups};

#[path = "adapt_summary_contract.rs"]
mod adapt_summary_contract;
