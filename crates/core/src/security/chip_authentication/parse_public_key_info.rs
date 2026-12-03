// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::algorithms::agreement_name;
use crate::errors::ErrorReason;
use crate::security::infos::{Agreement, SecurityProtocol};
use crate::security::protocol::resolve_protocol;
use crate::security::security_info::SecurityInfoError;
use openssl::pkey::{PKey, Public};

#[derive(Clone)]
pub struct ChipAuthenticationPublicKeyInfo {
    oid: String,
    pub_key: PKey<Public>,
    key_id: Option<i32>,
}

impl ChipAuthenticationPublicKeyInfo {
    pub const ID_PK_DH_OID: &'static str = "0.4.0.127.0.7.2.2.1.1";
    pub const ID_PK_ECDH_OID: &'static str = "0.4.0.127.0.7.2.2.1.2";

    pub fn check_required_identifier(oid: &str) -> bool {
        oid == Self::ID_PK_DH_OID || oid == Self::ID_PK_ECDH_OID
    }

    pub fn new(
        oid: String,
        pub_key: PKey<Public>,
        key_id: Option<i32>,
    ) -> Result<Self, SecurityInfoError> {
        if !Self::check_required_identifier(oid.as_str()) {
            return Err(SecurityInfoError::InvalidData(ErrorReason::InvalidInput));
        }
        if key_id.is_some_and(|id| id < 0) {
            return Err(crate::errors::SecurityInfoErrorReason::Identifier.into());
        }
        let agreement = Self::resolve_agreement(&oid)?;
        if agreement == Agreement::Ecdh {
            pub_key
                .ec_key()
                .and_then(|key| key.check_key())
                .map_err(|_| {
                    SecurityInfoError::Validation(crate::errors::SecurityInfoErrorReason::Key)
                })?;
        } else if pub_key.id() != openssl::pkey::Id::DH && pub_key.id() != openssl::pkey::Id::DHX {
            return Err(crate::errors::SecurityInfoErrorReason::Agreement.into());
        }
        Ok(Self {
            oid,
            pub_key,
            key_id,
        })
    }

    pub fn object_identifier(&self) -> &str {
        self.oid.as_str()
    }

    pub fn protocol_oid_string(&self) -> String {
        match self.oid.as_str() {
            Self::ID_PK_DH_OID => "id-PK-DH".to_string(),
            Self::ID_PK_ECDH_OID => "id-PK-ECDH".to_string(),
            _ => self.oid.clone(),
        }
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

    pub fn public_key(&self) -> &PKey<Public> {
        &self.pub_key
    }

    pub fn to_key_agreement_algorithm(oid: &str) -> Result<String, SecurityInfoError> {
        Ok(agreement_name(Self::resolve_agreement(oid)?).to_owned())
    }

    fn resolve_agreement(oid: &str) -> Result<Agreement, SecurityInfoError> {
        if !Self::check_required_identifier(oid) {
            return Err(SecurityInfoError::InvalidData(ErrorReason::InvalidInput));
        }
        match resolve_protocol(oid)? {
            SecurityProtocol::ChipAuthenticationKey(agreement) => Ok(agreement),
            _ => Err(SecurityInfoError::InvalidData(ErrorReason::InvalidInput)),
        }
    }
}

impl Drop for ChipAuthenticationPublicKeyInfo {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.oid.zeroize();
        self.key_id.zeroize();
    }
}
impl zeroize::ZeroizeOnDrop for ChipAuthenticationPublicKeyInfo {}
impl std::fmt::Debug for ChipAuthenticationPublicKeyInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChipAuthenticationPublicKeyInfo([REDACTED])")
    }
}
