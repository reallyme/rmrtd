// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[cfg(feature = "host-crypto")]
#[path = "parse_card_access.rs"]
pub mod card_access;
#[path = "parse_card_security.rs"]
pub mod card_security;
#[cfg(feature = "host-crypto")]
#[path = "chip_authentication/mod.rs"]
pub mod chip_authentication;
#[cfg(feature = "host-crypto")]
#[path = "parse_efdir_info.rs"]
pub mod efdir_info;
#[path = "define_infos.rs"]
pub mod infos;
#[cfg(feature = "host-crypto")]
#[path = "resolve_protocol.rs"]
pub(crate) mod protocol;
#[path = "protect_messages.rs"]
pub mod secure_messaging;
#[cfg(feature = "host-crypto")]
#[path = "parse_security_info.rs"]
pub mod security_info;

#[cfg(feature = "host-crypto")]
pub use crate::pace::PaceDomainParameterInfo;
#[cfg(feature = "host-crypto")]
pub use card_access::{CardAccess, CardAccessError};
pub use card_security::{CardSecurity, CardSecurityError};
#[cfg(feature = "host-crypto")]
pub use chip_authentication::{ChipAuthenticationInfo, ChipAuthenticationPublicKeyInfo};
#[cfg(feature = "host-crypto")]
pub use efdir_info::EfdirInfo;
pub use secure_messaging::{SecureMessagingKeys, SecureMessagingSession, WrappedCommand};
#[cfg(feature = "host-crypto")]
pub use security_info::{
    ActiveAuthenticationInfo, SecurityInfo, SecurityInfoError, TerminalAuthenticationInfo,
};
