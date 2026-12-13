// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Card-verifiable certificates and session-bound Terminal Authentication.
#![forbid(unsafe_code)]
#[path = "terminal_authentication/select_algorithm.rs"]
mod algorithm;
#[path = "terminal_authentication/bind.rs"]
mod binding;
#[path = "terminal_authentication/parse_certificate.rs"]
mod certificate;
pub use binding::TaIssuerBinding;
#[path = "terminal_authentication/define_error.rs"]
mod error;
#[path = "terminal_authentication/parse_key.rs"]
mod key;
#[path = "terminal_authentication/parse_metadata.rs"]
mod metadata;
pub use key::TaCryptoProvider;
#[path = "terminal_authentication/validate_chain.rs"]
mod chain;
pub use chain::{CvcTrustAnchor, ValidatedTaChain};
#[path = "terminal_authentication/parse_identifier.rs"]
mod identifier;
pub use identifier::TaChipIdentifier;
#[path = "terminal_authentication/establish_protocol.rs"]
mod protocol;
#[path = "terminal_authentication/encode_wire.rs"]
mod wire;
pub use algorithm::{TaAlgorithm, TaPolicy};
pub use certificate::{CvcCertificateView, CvcKeyTemplate};
pub use error::TaClockErrorReason;
pub use error::{TaError, TaErrorReason, TaSignerErrorReason, TaStage, TaTransportErrorReason};
pub use metadata::{CvcDate, CvcReferenceView, CvcRights, CvcRole, CvcaFileView};
pub use protocol::{TaClock, TaRequest, TaSession, TaSigner, TaSigningRequest, TaTransport};
pub use wire::{TaCommand, TaWireMode};

/// Local resource policy, independent of the certificate's cryptographic profile.
pub const MAX_CVC_BYTES: usize = 4096;
pub const MAX_TA_CHAIN_CERTIFICATES: usize = 8;
pub(crate) const MAX_TA_SIGNATURE_BYTES: usize = 384;
pub(crate) const TA_CHALLENGE_BYTES: u8 = 8;
