// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{SecurityInfo, SecurityInfoError};
use crate::errors::ErrorReason;
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct ActiveAuthenticationInfo {
    oid: String,
    version: i32,
    signature_algorithm_oid: Option<String>,
}

#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct TerminalAuthenticationInfo {
    oid: String,
    version: i32,
    file_id: Option<u16>,
    short_file_id: Option<u8>,
}

impl TerminalAuthenticationInfo {
    pub const VERSION_1: i32 = 1;
    pub const VERSION_2: i32 = 2;

    pub fn check_required_identifier(oid: &str) -> bool {
        oid == SecurityInfo::ID_TA_OID
    }

    pub fn new(
        oid: String,
        version: i32,
        file_id: Option<u16>,
        short_file_id: Option<u8>,
    ) -> Result<Self, SecurityInfoError> {
        use crate::errors::SecurityInfoErrorReason as R;
        if !Self::check_required_identifier(&oid) {
            return Err(R::Structure.into());
        }
        if !matches!(version, 1 | 2) {
            return Err(R::Version.into());
        }
        if version == 2 && file_id.is_some()
            || short_file_id.is_some() && file_id.is_none()
            || short_file_id.is_some_and(|v| !(1..=30).contains(&v))
        {
            return Err(R::FileReference.into());
        }
        Ok(Self {
            oid,
            version,
            file_id,
            short_file_id,
        })
    }

    pub fn object_identifier(&self) -> &str {
        self.oid.as_str()
    }

    pub fn protocol_oid_string(&self) -> String {
        Self::to_protocol_oid_string(self.oid.as_str())
    }

    pub fn version(&self) -> i32 {
        self.version
    }

    pub fn file_id(&self) -> Option<u16> {
        self.file_id
    }

    pub fn short_file_id(&self) -> Option<u8> {
        self.short_file_id
    }

    pub fn to_protocol_oid_string(oid: &str) -> String {
        match oid {
            SecurityInfo::ID_TA_OID => "id-TA".to_string(),
            SecurityInfo::ID_TA_RSA_OID => "id-TA-RSA".to_string(),
            SecurityInfo::ID_TA_RSA_V1_5_SHA_1_OID => "id-TA-RSA-v1-5-SHA-1".to_string(),
            SecurityInfo::ID_TA_RSA_V1_5_SHA_256_OID => "id-TA-RSA-v1-5-SHA-256".to_string(),
            SecurityInfo::ID_TA_RSA_PSS_SHA_1_OID => "id-TA-RSA-PSS-SHA-1".to_string(),
            SecurityInfo::ID_TA_RSA_PSS_SHA_256_OID => "id-TA-RSA-PSS-SHA-256".to_string(),
            SecurityInfo::ID_TA_ECDSA_OID => "id-TA-ECDSA".to_string(),
            SecurityInfo::ID_TA_ECDSA_SHA_1_OID => "id-TA-ECDSA-SHA-1".to_string(),
            SecurityInfo::ID_TA_ECDSA_SHA_224_OID => "id-TA-ECDSA-SHA-224".to_string(),
            SecurityInfo::ID_TA_ECDSA_SHA_256_OID => "id-TA-ECDSA-SHA-256".to_string(),
            _ => oid.to_string(),
        }
    }
}

impl ActiveAuthenticationInfo {
    pub const VERSION_1: i32 = 1;

    pub fn check_required_identifier(oid: &str) -> bool {
        oid == SecurityInfo::ID_AA_OID
    }

    pub fn new(
        oid: String,
        version: i32,
        signature_algorithm_oid: Option<String>,
    ) -> Result<Self, SecurityInfoError> {
        if !Self::check_required_identifier(oid.as_str()) {
            return Err(SecurityInfoError::InvalidData(ErrorReason::InvalidInput));
        }

        if version != 1 {
            return Err(crate::errors::SecurityInfoErrorReason::Version.into());
        }
        let signature_oid = signature_algorithm_oid
            .ok_or(SecurityInfoError::InvalidData(ErrorReason::MissingData))?;
        if !Self::is_supported_signature_algorithm_oid(signature_oid.as_str()) {
            return Err(SecurityInfoError::InvalidData(
                ErrorReason::UnsupportedOperation,
            ));
        }

        Ok(Self {
            oid,
            version,
            signature_algorithm_oid: Some(signature_oid),
        })
    }

    pub fn new_with_signature_algorithm(
        signature_algorithm_oid: String,
    ) -> Result<Self, SecurityInfoError> {
        Self::new(
            SecurityInfo::ID_AA_OID.to_string(),
            Self::VERSION_1,
            Some(signature_algorithm_oid),
        )
    }

    pub fn object_identifier(&self) -> &str {
        self.oid.as_str()
    }

    pub fn protocol_oid_string(&self) -> String {
        Self::to_protocol_oid_string(self.oid.as_str())
    }

    pub fn signature_algorithm_oid_string(&self) -> Option<String> {
        Self::to_signature_algorithm_oid_string(self.signature_algorithm_oid.as_deref())
    }

    pub fn version(&self) -> i32 {
        self.version
    }

    pub fn signature_algorithm_oid(&self) -> Option<&str> {
        self.signature_algorithm_oid.as_deref()
    }

    pub fn is_supported_signature_algorithm_oid(oid: &str) -> bool {
        matches!(
            oid,
            SecurityInfo::ECDSA_PLAIN_SHA1_OID
                | SecurityInfo::ECDSA_PLAIN_SHA224_OID
                | SecurityInfo::ECDSA_PLAIN_SHA256_OID
                | SecurityInfo::ECDSA_PLAIN_SHA384_OID
                | SecurityInfo::ECDSA_PLAIN_SHA512_OID
                | SecurityInfo::ECDSA_PLAIN_RIPEMD160_OID
        )
    }

    pub fn signature_algorithm_name_from_oid(oid: &str) -> Result<&'static str, SecurityInfoError> {
        match oid {
            SecurityInfo::ECDSA_PLAIN_SHA1_OID => Ok("SHA1withECDSA"),
            SecurityInfo::ECDSA_PLAIN_SHA224_OID => Ok("SHA224withECDSA"),
            SecurityInfo::ECDSA_PLAIN_SHA256_OID => Ok("SHA256withECDSA"),
            SecurityInfo::ECDSA_PLAIN_SHA384_OID => Ok("SHA384withECDSA"),
            SecurityInfo::ECDSA_PLAIN_SHA512_OID => Ok("SHA512withECDSA"),
            SecurityInfo::ECDSA_PLAIN_RIPEMD160_OID => Ok("RIPEMD160withECDSA"),
            _ => Err(SecurityInfoError::InvalidData(
                ErrorReason::UnsupportedOperation,
            )),
        }
    }

    fn to_protocol_oid_string(oid: &str) -> String {
        if oid == SecurityInfo::ID_AA_OID {
            "id-AA".to_string()
        } else {
            oid.to_string()
        }
    }

    fn to_signature_algorithm_oid_string(oid: Option<&str>) -> Option<String> {
        if oid == Some(SecurityInfo::ECDSA_PLAIN_SHA1_OID) {
            return Some("ecdsa-plain-SHA1".to_string());
        }
        if oid == Some(SecurityInfo::ECDSA_PLAIN_SHA224_OID) {
            return Some("ecdsa-plain-SHA224".to_string());
        }
        if oid == Some(SecurityInfo::ECDSA_PLAIN_SHA256_OID) {
            return Some("ecdsa-plain-SHA256".to_string());
        }
        if oid == Some(SecurityInfo::ECDSA_PLAIN_SHA384_OID) {
            return Some("ecdsa-plain-SHA384".to_string());
        }
        if oid == Some(SecurityInfo::ECDSA_PLAIN_SHA512_OID) {
            return Some("ecdsa-plain-SHA512".to_string());
        }
        if oid == Some(SecurityInfo::ECDSA_PLAIN_RIPEMD160_OID) {
            return Some("ecdsa-plain-RIPEMD160".to_string());
        }
        oid.map(str::to_string)
    }
}

impl std::fmt::Debug for ActiveAuthenticationInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ActiveAuthenticationInfo([REDACTED])")
    }
}
impl std::fmt::Debug for TerminalAuthenticationInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TerminalAuthenticationInfo([REDACTED])")
    }
}
