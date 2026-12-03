// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "derive_agreement.rs"]
mod agreement;
#[path = "authenticate.rs"]
mod authentication;
#[path = "parse_authority.rs"]
mod authority;
#[path = "verify_cam.rs"]
mod cam;
#[path = "define_error.rs"]
mod error;
#[path = "derive_integrated.rs"]
mod integrated;
#[path = "derive_mapping.rs"]
mod mapping;
#[path = "decrypt_nonce.rs"]
mod nonce;
#[path = "parse_public_key.rs"]
mod public_key;
#[path = "select.rs"]
mod select;
#[path = "manage_session.rs"]
mod session;
#[path = "derive_static_key.rs"]
mod static_key;
#[path = "select_suite.rs"]
mod suite;
#[path = "exchange_transport.rs"]
mod transport;
#[path = "encode_wire.rs"]
mod wire;
pub use agreement::PaceAgreement;
pub use authentication::PaceAuthentication;
pub use authority::PaceAuthorityReferences;
pub use cam::{PaceCamEvidence, PaceCamVerification};
pub use error::{PaceError, PaceErrorReason, PaceStage, PaceTransportErrorReason};
pub use mapping::PaceMapping;
pub use nonce::PaceNonce;
pub use select::PaceStart;
pub use session::PaceSession;
pub use static_key::PaceStaticKey;
pub use suite::{PacePasswordPolicy, PacePolicy, PaceSuite};
pub use transport::{PaceEstablished, PaceTransport, establish_pace};
pub use wire::{MAX_PACE_RESPONSE_BYTES, PaceCommand, PaceParameterReference};
#[cfg(feature = "host-crypto")]
#[path = "parse_domain_parameters.rs"]
pub mod pace_domain_parameter_info;
#[cfg(feature = "host-crypto")]
#[path = "parse_pace_info.rs"]
pub mod pace_info;
#[path = "derive_key_spec.rs"]
pub mod pace_key_spec;
#[path = "define_protocol_error.rs"]
pub mod pace_protocol_error;

#[cfg(feature = "host-crypto")]
pub use pace_domain_parameter_info::{PaceDomainParameterInfo, PaceDomainParameterInfoError};
#[cfg(feature = "host-crypto")]
pub use pace_info::{
    PaceCipherAlgorithm, PaceDigestAlgorithm, PaceInfo, PaceInfoError, PaceKeyAgreementAlgorithm,
    PaceMappingType,
};
pub use pace_key_spec::{
    PaceKeyReference, PaceKeySpec, PaceKeySpecError, PaceSecretKeyAlgorithm, PaceSecretKeySpec,
};
pub use pace_protocol_error::PaceProtocolError;
