// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Issuer-bound Active Authentication with distinct collection and freshness states.
#[path = "active_authentication/define_error.rs"]
mod error;
#[path = "active_authentication/parse_key.rs"]
mod key;
#[path = "active_authentication/validate_policy.rs"]
mod policy;
#[path = "active_authentication/parse_response.rs"]
mod response;
#[path = "active_authentication/verify_server.rs"]
mod server;
#[path = "active_authentication/exchange_transport.rs"]
mod transport;
#[path = "active_authentication/verify.rs"]
mod verification;
pub use error::{AaErrorReason, AaStoreErrorReason, AaTransportErrorReason};
pub use key::{AaKey, AuthenticatedAaKey};
pub use policy::{AaAlgorithm, AaPolicy};
pub use response::{AaNonce, AaResponse, SignatureVerifiedAa};
pub use server::{AaNonceRegistry, AaSessionBinding, PendingAaChallenge, VerifiedAa};
pub use transport::{AaCommand, AaTransport, MAX_AA_RESPONSE_BYTES, collect_active_authentication};
pub const AA_NONCE_BYTES: usize = 8;
pub const MAX_AA_SIGNATURE_BYTES: usize = 1024;
