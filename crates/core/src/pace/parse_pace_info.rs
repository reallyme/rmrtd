// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "pace_info/resolve_algorithms.rs"]
mod algorithms;
#[path = "pace_info/create_mapping_key.rs"]
mod keys;
#[path = "pace_info/encode_name.rs"]
mod names;
#[path = "pace_info/parse_parameters.rs"]
mod parameters;
use crate::errors::ErrorReason;
use algorithms::PaceAlgorithms;
use openssl::error::ErrorStack;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaceMappingType {
    Gm,
    Im,
    Cam,
}

impl PaceMappingType {
    pub fn description(self) -> &'static str {
        match self {
            Self::Gm => "Generic Mapping",
            Self::Im => "Integrated Mapping",
            Self::Cam => "Chip Authentication Mapping",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaceKeyAgreementAlgorithm {
    Dh,
    Ecdh,
}

impl PaceKeyAgreementAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dh => "DH",
            Self::Ecdh => "ECDH",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaceCipherAlgorithm {
    DesEde,
    Aes,
}

impl PaceCipherAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DesEde => "DESede",
            Self::Aes => "AES",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaceDigestAlgorithm {
    Sha1,
    Sha256,
}

impl PaceDigestAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA-1",
            Self::Sha256 => "SHA-256",
        }
    }
}

#[derive(Debug, Error)]
pub enum PaceInfoError {
    #[error("invalid security information: {0}")]
    Validation(crate::errors::SecurityInfoErrorReason),
    #[error("invalid PACE data: {0}")]
    InvalidData(ErrorReason),
    #[error("unsupported PACE agreement algorithm: {0}")]
    UnsupportedAgreementAlgorithm(ErrorReason),
    #[error("OpenSSL failure: {0}")]
    OpenSsl(ErrorReason),
}

impl From<ErrorStack> for PaceInfoError {
    fn from(value: ErrorStack) -> Self {
        Self::OpenSsl(
            value
                .errors()
                .first()
                .map(|entry| ErrorReason::CryptoFailure(entry.code()))
                .unwrap_or(ErrorReason::CryptoOperationFailed),
        )
    }
}

#[derive(Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct PaceInfo {
    oid: String,
    version: i32,
    parameter_id: Option<i32>,
    // These public registry choices contain no received bytes or secret material.
    #[zeroize(skip)]
    algorithms: PaceAlgorithms,
}

impl PaceInfo {
    // ICAO Doc 9303-11 9.2.3 assigns these roots and all supported descendants.
    pub const ID_BSI: &'static str = "0.4.0.127.0.7";
    pub const ID_PACE: &'static str = "0.4.0.127.0.7.2.2.4";

    pub const ID_PACE_DH_GM_3DES_CBC_CBC: &'static str = "0.4.0.127.0.7.2.2.4.1.1";
    pub const ID_PACE_DH_GM_AES_CBC_CMAC_128: &'static str = "0.4.0.127.0.7.2.2.4.1.2";
    pub const ID_PACE_DH_GM_AES_CBC_CMAC_192: &'static str = "0.4.0.127.0.7.2.2.4.1.3";
    pub const ID_PACE_DH_GM_AES_CBC_CMAC_256: &'static str = "0.4.0.127.0.7.2.2.4.1.4";

    pub const ID_PACE_ECDH_GM_3DES_CBC_CBC: &'static str = "0.4.0.127.0.7.2.2.4.2.1";
    pub const ID_PACE_ECDH_GM_AES_CBC_CMAC_128: &'static str = "0.4.0.127.0.7.2.2.4.2.2";
    pub const ID_PACE_ECDH_GM_AES_CBC_CMAC_192: &'static str = "0.4.0.127.0.7.2.2.4.2.3";
    pub const ID_PACE_ECDH_GM_AES_CBC_CMAC_256: &'static str = "0.4.0.127.0.7.2.2.4.2.4";

    pub const ID_PACE_DH_IM_3DES_CBC_CBC: &'static str = "0.4.0.127.0.7.2.2.4.3.1";
    pub const ID_PACE_DH_IM_AES_CBC_CMAC_128: &'static str = "0.4.0.127.0.7.2.2.4.3.2";
    pub const ID_PACE_DH_IM_AES_CBC_CMAC_192: &'static str = "0.4.0.127.0.7.2.2.4.3.3";
    pub const ID_PACE_DH_IM_AES_CBC_CMAC_256: &'static str = "0.4.0.127.0.7.2.2.4.3.4";

    pub const ID_PACE_ECDH_IM_3DES_CBC_CBC: &'static str = "0.4.0.127.0.7.2.2.4.4.1";
    pub const ID_PACE_ECDH_IM_AES_CBC_CMAC_128: &'static str = "0.4.0.127.0.7.2.2.4.4.2";
    pub const ID_PACE_ECDH_IM_AES_CBC_CMAC_192: &'static str = "0.4.0.127.0.7.2.2.4.4.3";
    pub const ID_PACE_ECDH_IM_AES_CBC_CMAC_256: &'static str = "0.4.0.127.0.7.2.2.4.4.4";

    pub const ID_PACE_ECDH_CAM_AES_CBC_CMAC_128: &'static str = "0.4.0.127.0.7.2.2.4.6.2";
    pub const ID_PACE_ECDH_CAM_AES_CBC_CMAC_192: &'static str = "0.4.0.127.0.7.2.2.4.6.3";
    pub const ID_PACE_ECDH_CAM_AES_CBC_CMAC_256: &'static str = "0.4.0.127.0.7.2.2.4.6.4";

    // ICAO Doc 9303-11 9.5.1 Table 12 assigns the standardized domain IDs.
    pub const PARAM_ID_GFP_1024_160: i32 = 0;
    pub const PARAM_ID_GFP_2048_224: i32 = 1;
    pub const PARAM_ID_GFP_2048_256: i32 = 2;
    pub const PARAM_ID_ECP_NIST_P192_R1: i32 = 8;
    pub const PARAM_ID_ECP_BRAINPOOL_P192_R1: i32 = 9;
    pub const PARAM_ID_ECP_NIST_P224_R1: i32 = 10;
    pub const PARAM_ID_ECP_BRAINPOOL_P224_R1: i32 = 11;
    pub const PARAM_ID_ECP_NIST_P256_R1: i32 = 12;
    pub const PARAM_ID_ECP_BRAINPOOL_P256_R1: i32 = 13;
    pub const PARAM_ID_ECP_BRAINPOOL_P320_R1: i32 = 14;
    pub const PARAM_ID_ECP_NIST_P384_R1: i32 = 15;
    pub const PARAM_ID_ECP_BRAINPOOL_P384_R1: i32 = 16;
    pub const PARAM_ID_ECP_BRAINPOOL_P512_R1: i32 = 17;
    pub const PARAM_ID_ECP_NIST_P521_R1: i32 = 18;

    pub fn allowed_identifiers() -> &'static [&'static str] {
        &[
            Self::ID_PACE_DH_GM_3DES_CBC_CBC,
            Self::ID_PACE_DH_GM_AES_CBC_CMAC_128,
            Self::ID_PACE_DH_GM_AES_CBC_CMAC_192,
            Self::ID_PACE_DH_GM_AES_CBC_CMAC_256,
            Self::ID_PACE_DH_IM_3DES_CBC_CBC,
            Self::ID_PACE_DH_IM_AES_CBC_CMAC_128,
            Self::ID_PACE_DH_IM_AES_CBC_CMAC_192,
            Self::ID_PACE_DH_IM_AES_CBC_CMAC_256,
            Self::ID_PACE_ECDH_GM_3DES_CBC_CBC,
            Self::ID_PACE_ECDH_GM_AES_CBC_CMAC_128,
            Self::ID_PACE_ECDH_GM_AES_CBC_CMAC_192,
            Self::ID_PACE_ECDH_GM_AES_CBC_CMAC_256,
            Self::ID_PACE_ECDH_IM_3DES_CBC_CBC,
            Self::ID_PACE_ECDH_IM_AES_CBC_CMAC_128,
            Self::ID_PACE_ECDH_IM_AES_CBC_CMAC_192,
            Self::ID_PACE_ECDH_IM_AES_CBC_CMAC_256,
            Self::ID_PACE_ECDH_CAM_AES_CBC_CMAC_128,
            Self::ID_PACE_ECDH_CAM_AES_CBC_CMAC_192,
            Self::ID_PACE_ECDH_CAM_AES_CBC_CMAC_256,
        ]
    }

    pub fn check_required_identifier(oid: &str) -> bool {
        Self::allowed_identifiers().contains(&oid)
    }
}

impl std::fmt::Debug for PaceInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PaceInfo([REDACTED])")
    }
}
