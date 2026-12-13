// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ICAO 9303 protected APDUs with authenticated responses and terminal failure.
#[path = "secure_messaging/encode_apdu.rs"]
mod apdu;
#[path = "secure_messaging/encode_command.rs"]
mod command;
#[path = "secure_messaging/compute_protection.rs"]
mod crypto;
#[path = "secure_messaging/define_error.rs"]
mod error;
#[path = "secure_messaging/define_keys.rs"]
mod keys;
#[path = "secure_messaging/parse_response.rs"]
mod response;
#[path = "secure_messaging/manage_session.rs"]
mod session;

pub use apdu::{CommandApduView, ExpectedLength};
pub use error::SecureMessagingErrorReason;
pub use keys::{SecureMessagingKeys, SecureMessagingPolicy, SecureMessagingSuite};
use rmrtd_types::SensitiveBytes;
pub use session::SecureMessagingSession;

pub const MAX_COMMAND_DATA_BYTES: usize = 65_535;
pub const MAX_RESPONSE_APDU_BYTES: usize = 65_538;
pub struct WrappedCommand {
    encoded: SensitiveBytes,
}
impl WrappedCommand {
    pub fn encoded(&self) -> &[u8] {
        &self.encoded
    }
}
pub struct SecureMessagingResponse {
    data: SensitiveBytes,
    status: u16,
}
impl SecureMessagingResponse {
    pub fn data(&self) -> &[u8] {
        &self.data
    }
    pub fn status_word(&self) -> u16 {
        self.status
    }
}
impl zeroize::ZeroizeOnDrop for WrappedCommand {}
impl zeroize::ZeroizeOnDrop for SecureMessagingResponse {}
impl std::fmt::Debug for WrappedCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WrappedCommand([REDACTED])")
    }
}
impl std::fmt::Debug for SecureMessagingResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecureMessagingResponse([REDACTED])")
    }
}
