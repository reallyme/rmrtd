// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "security_info/authenticate.rs"]
mod authentication;
#[path = "security_info/create_from_view.rs"]
mod from_view;
use crate::errors::ErrorReason;
use crate::pace::{PaceDomainParameterInfo, PaceInfo};
use crate::security::chip_authentication::{
    ChipAuthenticationInfo, ChipAuthenticationPublicKeyInfo,
};
use crate::security::efdir_info::EfdirInfo;
pub use authentication::{ActiveAuthenticationInfo, TerminalAuthenticationInfo};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SecurityInfoError {
    #[error("invalid security information: {0}")]
    Validation(#[from] crate::errors::SecurityInfoErrorReason),
    #[error("invalid SecurityInfo ASN.1/TLV structure: {0}")]
    InvalidStructure(ErrorReason),
    #[error("invalid OID: {0}")]
    InvalidOid(ErrorReason),
    #[error("invalid integer content for {field}: {reason}")]
    InvalidInteger {
        field: crate::errors::ValidationContext,
        reason: ErrorReason,
    },
    #[error("invalid data: {0}")]
    InvalidData(ErrorReason),
    #[error("OpenSSL error: {0}")]
    OpenSsl(ErrorReason),
}

#[derive(Debug)]
pub enum SecurityInfo {
    ChipAuthenticationPublicKeyInfo(ChipAuthenticationPublicKeyInfo),
    ChipAuthenticationInfo(ChipAuthenticationInfo),
    PaceInfo(PaceInfo),
    PaceDomainParameterInfo(PaceDomainParameterInfo),
    ActiveAuthenticationInfo(ActiveAuthenticationInfo),
    TerminalAuthenticationInfo(TerminalAuthenticationInfo),
    EfdirInfo(EfdirInfo),
}

impl SecurityInfo {
    // Active Authentication OID
    pub const ID_AA_OID: &'static str = "2.23.136.1.1.5";

    // Active Authentication Signature Algorithm OIDS
    // Specified in BSI TR 03111 Section 5.2.1.
    pub const ECDSA_PLAIN_SIGNATURES: &'static str = "0.4.0.127.0.7.1.1.4.1";
    pub const ECDSA_PLAIN_SHA1_OID: &'static str = "0.4.0.127.0.7.1.1.4.1.1";
    pub const ECDSA_PLAIN_SHA224_OID: &'static str = "0.4.0.127.0.7.1.1.4.1.2";
    pub const ECDSA_PLAIN_SHA256_OID: &'static str = "0.4.0.127.0.7.1.1.4.1.3";
    pub const ECDSA_PLAIN_SHA384_OID: &'static str = "0.4.0.127.0.7.1.1.4.1.4";
    pub const ECDSA_PLAIN_SHA512_OID: &'static str = "0.4.0.127.0.7.1.1.4.1.5";
    pub const ECDSA_PLAIN_RIPEMD160_OID: &'static str = "0.4.0.127.0.7.1.1.4.1.6";

    // Chip Authentication Public Key OIDS
    pub const ID_PK_DH_OID: &'static str = "0.4.0.127.0.7.2.2.1.1";
    pub const ID_PK_ECDH_OID: &'static str = "0.4.0.127.0.7.2.2.1.2";

    // Chip Authentication OIDS
    pub const ID_CA_DH_3DES_CBC_CBC_OID: &'static str = "0.4.0.127.0.7.2.2.3.1.1";
    pub const ID_CA_ECDH_3DES_CBC_CBC_OID: &'static str = "0.4.0.127.0.7.2.2.3.2.1";
    pub const ID_CA_DH_AES_CBC_CMAC_128_OID: &'static str = "0.4.0.127.0.7.2.2.3.1.2";
    pub const ID_CA_DH_AES_CBC_CMAC_192_OID: &'static str = "0.4.0.127.0.7.2.2.3.1.3";
    pub const ID_CA_DH_AES_CBC_CMAC_256_OID: &'static str = "0.4.0.127.0.7.2.2.3.1.4";
    pub const ID_CA_ECDH_AES_CBC_CMAC_128_OID: &'static str = "0.4.0.127.0.7.2.2.3.2.2";
    pub const ID_CA_ECDH_AES_CBC_CMAC_192_OID: &'static str = "0.4.0.127.0.7.2.2.3.2.3";
    pub const ID_CA_ECDH_AES_CBC_CMAC_256_OID: &'static str = "0.4.0.127.0.7.2.2.3.2.4";

    // Terminal Authentication OID
    pub const ID_TA_OID: &'static str = "0.4.0.127.0.7.2.2.2";
    pub const ID_TA_RSA_OID: &'static str = "0.4.0.127.0.7.2.2.2.1";
    pub const ID_TA_RSA_V1_5_SHA_1_OID: &'static str = "0.4.0.127.0.7.2.2.2.1.1";
    pub const ID_TA_RSA_V1_5_SHA_256_OID: &'static str = "0.4.0.127.0.7.2.2.2.1.2";
    pub const ID_TA_RSA_PSS_SHA_1_OID: &'static str = "0.4.0.127.0.7.2.2.2.1.3";
    pub const ID_TA_RSA_PSS_SHA_256_OID: &'static str = "0.4.0.127.0.7.2.2.2.1.4";
    pub const ID_TA_ECDSA_OID: &'static str = "0.4.0.127.0.7.2.2.2.2";
    pub const ID_TA_ECDSA_SHA_1_OID: &'static str = "0.4.0.127.0.7.2.2.2.2.1";
    pub const ID_TA_ECDSA_SHA_224_OID: &'static str = "0.4.0.127.0.7.2.2.2.2.2";
    pub const ID_TA_ECDSA_SHA_256_OID: &'static str = "0.4.0.127.0.7.2.2.2.2.3";

    // PACE protocol identifiers.
    pub const ID_BSI: &'static str = "0.4.0.127.0.7";
    pub const ID_PACE: &'static str = "0.4.0.127.0.7.2.2.4";
    pub const ID_PACE_DH_GM: &'static str = "0.4.0.127.0.7.2.2.4.1";
    pub const ID_PACE_DH_GM_3DES_CBC_CBC: &'static str = "0.4.0.127.0.7.2.2.4.1.1";
    pub const ID_PACE_DH_GM_AES_CBC_CMAC_128: &'static str = "0.4.0.127.0.7.2.2.4.1.2";
    pub const ID_PACE_DH_GM_AES_CBC_CMAC_192: &'static str = "0.4.0.127.0.7.2.2.4.1.3";
    pub const ID_PACE_DH_GM_AES_CBC_CMAC_256: &'static str = "0.4.0.127.0.7.2.2.4.1.4";

    pub const ID_PACE_ECDH_GM: &'static str = "0.4.0.127.0.7.2.2.4.2";
    pub const ID_PACE_ECDH_GM_3DES_CBC_CBC: &'static str = "0.4.0.127.0.7.2.2.4.2.1";
    pub const ID_PACE_ECDH_GM_AES_CBC_CMAC_128: &'static str = "0.4.0.127.0.7.2.2.4.2.2";
    pub const ID_PACE_ECDH_GM_AES_CBC_CMAC_192: &'static str = "0.4.0.127.0.7.2.2.4.2.3";
    pub const ID_PACE_ECDH_GM_AES_CBC_CMAC_256: &'static str = "0.4.0.127.0.7.2.2.4.2.4";

    pub const ID_PACE_DH_IM: &'static str = "0.4.0.127.0.7.2.2.4.3";
    pub const ID_PACE_DH_IM_3DES_CBC_CBC: &'static str = "0.4.0.127.0.7.2.2.4.3.1";
    pub const ID_PACE_DH_IM_AES_CBC_CMAC_128: &'static str = "0.4.0.127.0.7.2.2.4.3.2";
    pub const ID_PACE_DH_IM_AES_CBC_CMAC_192: &'static str = "0.4.0.127.0.7.2.2.4.3.3";
    pub const ID_PACE_DH_IM_AES_CBC_CMAC_256: &'static str = "0.4.0.127.0.7.2.2.4.3.4";

    pub const ID_PACE_ECDH_IM: &'static str = "0.4.0.127.0.7.2.2.4.4";
    pub const ID_PACE_ECDH_IM_3DES_CBC_CBC: &'static str = "0.4.0.127.0.7.2.2.4.4.1";
    pub const ID_PACE_ECDH_IM_AES_CBC_CMAC_128: &'static str = "0.4.0.127.0.7.2.2.4.4.2";
    pub const ID_PACE_ECDH_IM_AES_CBC_CMAC_192: &'static str = "0.4.0.127.0.7.2.2.4.4.3";
    pub const ID_PACE_ECDH_IM_AES_CBC_CMAC_256: &'static str = "0.4.0.127.0.7.2.2.4.4.4";

    pub const ID_PACE_ECDH_CAM: &'static str = "0.4.0.127.0.7.2.2.4.6";
    pub const ID_PACE_ECDH_CAM_AES_CBC_CMAC_128: &'static str = "0.4.0.127.0.7.2.2.4.6.2";
    pub const ID_PACE_ECDH_CAM_AES_CBC_CMAC_192: &'static str = "0.4.0.127.0.7.2.2.4.6.3";
    pub const ID_PACE_ECDH_CAM_AES_CBC_CMAC_256: &'static str = "0.4.0.127.0.7.2.2.4.6.4";
    pub const ID_EFDIR_OID: &'static str = "2.23.136.1.1.13";

    pub fn object_identifier(&self) -> &str {
        match self {
            Self::ChipAuthenticationPublicKeyInfo(v) => v.object_identifier(),
            Self::ChipAuthenticationInfo(v) => v.object_identifier(),
            Self::PaceInfo(v) => v.object_identifier(),
            Self::PaceDomainParameterInfo(v) => v.object_identifier(),
            Self::ActiveAuthenticationInfo(v) => v.object_identifier(),
            Self::TerminalAuthenticationInfo(v) => v.object_identifier(),
            Self::EfdirInfo(v) => v.object_identifier(),
        }
    }

    pub fn protocol_oid_string(&self) -> String {
        match self {
            Self::ChipAuthenticationPublicKeyInfo(v) => v.protocol_oid_string(),
            Self::ChipAuthenticationInfo(v) => v.protocol_oid_string(),
            Self::PaceInfo(v) => v.protocol_oid_string(),
            Self::PaceDomainParameterInfo(v) => v.protocol_oid_string(),
            Self::ActiveAuthenticationInfo(v) => v.protocol_oid_string(),
            Self::TerminalAuthenticationInfo(v) => v.protocol_oid_string(),
            Self::EfdirInfo(v) => v.protocol_oid_string().to_string(),
        }
    }
}
