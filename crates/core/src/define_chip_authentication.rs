// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Issuer-bound CA version 1 with protected key confirmation and server ownership.
/// A raw symmetric key cannot be imported as CA verification authority.
/// ```compile_fail
/// use rmrtd_core::challenge::bind_chip_authentication_mac_key;
/// ```
#[path = "chip_authentication/derive_agreement.rs"]
mod agreement;
#[path = "chip_authentication/define_error.rs"]
mod error;
#[path = "chip_authentication/parse_key.rs"]
mod key;
#[path = "chip_authentication/verify_server.rs"]
mod server;
#[path = "chip_authentication/select_suite.rs"]
mod suite;
#[path = "chip_authentication/exchange_transport.rs"]
mod transport;
#[path = "chip_authentication/encode_wire.rs"]
mod wire;
pub use agreement::CaAgreement;
pub use error::{CaError, CaErrorReason, CaStage, CaStoreErrorReason, CaTransportErrorReason};
pub use key::{AuthenticatedCaKey, CaKey, CaSelection};
pub use server::{CaEphemeralRegistry, CaSessionBinding, PendingCaChallenge, VerifiedCa};
pub use suite::{CaCommandMode, CaPolicy, CaSuite, CaWireMode};
pub use transport::{CaSession, CaTransport, ConfirmedCaSession};
pub use wire::CaCommand;
pub const MAX_CA_RESPONSE_BYTES: usize = 512;
