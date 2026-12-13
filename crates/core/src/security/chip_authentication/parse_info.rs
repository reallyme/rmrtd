// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::algorithms::CaAlgorithms;
use crate::security::security_info::SecurityInfoError;

#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct ChipAuthenticationInfo {
    oid: String,
    version: i32,
    key_id: Option<i32>,
    // Public registered algorithms contain no key material or received evidence.
    #[zeroize(skip)]
    pub(super) algorithms: CaAlgorithms,
}

impl ChipAuthenticationInfo {
    pub const ID_CA_DH_3DES_CBC_CBC_OID: &'static str = "0.4.0.127.0.7.2.2.3.1.1";
    pub const ID_CA_ECDH_3DES_CBC_CBC_OID: &'static str = "0.4.0.127.0.7.2.2.3.2.1";
    pub const ID_CA_DH_AES_CBC_CMAC_128_OID: &'static str = "0.4.0.127.0.7.2.2.3.1.2";
    pub const ID_CA_DH_AES_CBC_CMAC_192_OID: &'static str = "0.4.0.127.0.7.2.2.3.1.3";
    pub const ID_CA_DH_AES_CBC_CMAC_256_OID: &'static str = "0.4.0.127.0.7.2.2.3.1.4";
    pub const ID_CA_ECDH_AES_CBC_CMAC_128_OID: &'static str = "0.4.0.127.0.7.2.2.3.2.2";
    pub const ID_CA_ECDH_AES_CBC_CMAC_192_OID: &'static str = "0.4.0.127.0.7.2.2.3.2.3";
    pub const ID_CA_ECDH_AES_CBC_CMAC_256_OID: &'static str = "0.4.0.127.0.7.2.2.3.2.4";

    pub fn check_required_identifier(oid: &str) -> bool {
        matches!(
            oid,
            Self::ID_CA_DH_3DES_CBC_CBC_OID
                | Self::ID_CA_ECDH_3DES_CBC_CBC_OID
                | Self::ID_CA_DH_AES_CBC_CMAC_128_OID
                | Self::ID_CA_DH_AES_CBC_CMAC_192_OID
                | Self::ID_CA_DH_AES_CBC_CMAC_256_OID
                | Self::ID_CA_ECDH_AES_CBC_CMAC_128_OID
                | Self::ID_CA_ECDH_AES_CBC_CMAC_192_OID
                | Self::ID_CA_ECDH_AES_CBC_CMAC_256_OID
        )
    }

    pub fn new(oid: String, version: i32, key_id: Option<i32>) -> Result<Self, SecurityInfoError> {
        let algorithms = CaAlgorithms::parse(&oid)?;
        if !matches!(version, 1 | 2) {
            return Err(crate::errors::SecurityInfoErrorReason::Version.into());
        }
        if key_id.is_some_and(|id| id < 0) {
            return Err(crate::errors::SecurityInfoErrorReason::Identifier.into());
        }
        Ok(Self {
            oid,
            version,
            key_id,
            algorithms,
        })
    }

    pub fn object_identifier(&self) -> &str {
        self.oid.as_str()
    }

    pub fn protocol_oid_string(&self) -> String {
        self.algorithms.name()
    }

    /// Preserve absence: an omitted key reference is distinct from key identifier zero.
    pub fn key_id(&self) -> Option<i32> {
        self.key_id
    }

    pub fn key_id_optional(&self) -> Option<&i32> {
        self.key_id.as_ref()
    }

    pub fn key_id_optional_i32(&self) -> Option<i32> {
        self.key_id
    }

    pub fn version(&self) -> i32 {
        self.version
    }
}

impl std::fmt::Debug for ChipAuthenticationInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChipAuthenticationInfo([REDACTED])")
    }
}
