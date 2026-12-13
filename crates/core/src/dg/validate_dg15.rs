// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::DataGroupValidationError;
use crate::memory::ActiveAuthPublicKey;
use crate::parsing::ber_tlv::parse_tlv_exact;
#[cfg(feature = "host-crypto")]
use openssl::pkey::{PKey, Public};
use rmrtd_crypto::active_authentication::AaCryptoProvider;
use rmrtd_crypto::primitives::{PublicKeyAlgorithm, PublicKeyInfoView};

pub const DG15_TAG: u32 = 0x6F;
const MAX_DG15_PAYLOAD_LENGTH: usize = 4 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dg15PublicKeyKind {
    Ecdsa,
    Rsa,
}

#[derive(Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct Dg15Validation {
    pub public_key_container_length: usize,
    #[zeroize(skip)]
    pub public_key_kind: Option<Dg15PublicKeyKind>,
    pub has_ecdsa_public_key: bool,
    pub has_rsa_public_key: bool,
    pub active_auth_public_key_der: Option<ActiveAuthPublicKey>,
}

pub fn validate_dg15(bytes: &[u8]) -> Result<Dg15Validation, DataGroupValidationError> {
    #[cfg(feature = "host-crypto")]
    let provider = rmrtd_crypto::active_authentication::HostAaCrypto;
    #[cfg(not(feature = "host-crypto"))]
    let provider = rmrtd_crypto::active_authentication::SoftwareAaCrypto;
    validate_dg15_with_provider(bytes, &provider)
}

pub fn validate_dg15_with_provider(
    bytes: &[u8],
    provider: &impl AaCryptoProvider,
) -> Result<Dg15Validation, DataGroupValidationError> {
    let root = parse_tlv_exact(bytes)?;
    if root.tag != DG15_TAG {
        return Err(DataGroupValidationError::UnexpectedTag {
            expected: DG15_TAG,
            actual: root.tag,
        });
    }

    if root.value.is_empty() {
        return Err(DataGroupValidationError::LengthBelowMinimum {
            field: crate::errors::ValidationContext::Dg15Payload,
            minimum: 1,
            actual: 0,
        });
    }
    if root.value.len() > MAX_DG15_PAYLOAD_LENGTH {
        return Err(DataGroupValidationError::LengthAboveMaximum {
            field: crate::errors::ValidationContext::Dg15Payload,
            maximum: MAX_DG15_PAYLOAD_LENGTH,
            actual: root.value.len(),
        });
    }

    // ICAO 9303-11 6.1.5 requires a DER SubjectPublicKeyInfo, with an RSA
    // or prime-field EC key. Framing alone does not establish a usable key.
    let key = PublicKeyInfoView::parse(root.value)
        .map_err(|_| DataGroupValidationError::InvalidAsn1Value)?;
    provider
        .inspect_key(&key)
        .map_err(|_| DataGroupValidationError::InvalidAsn1Value)?;
    let key_kind = Some(match key.algorithm() {
        PublicKeyAlgorithm::Rsa => Dg15PublicKeyKind::Rsa,
        PublicKeyAlgorithm::Ec => Dg15PublicKeyKind::Ecdsa,
        _ => return Err(DataGroupValidationError::InvalidAsn1Value),
    });
    let active_auth_public_key_der = Some(ActiveAuthPublicKey::from_slice(
        root.value,
        crate::errors::ValidationContext::Dg15PublicKeyDer,
    )?);

    Ok(Dg15Validation {
        public_key_container_length: root.value.len(),
        public_key_kind: key_kind,
        has_ecdsa_public_key: key_kind == Some(Dg15PublicKeyKind::Ecdsa),
        has_rsa_public_key: key_kind == Some(Dg15PublicKeyKind::Rsa),
        active_auth_public_key_der,
    })
}

#[cfg(feature = "host-crypto")]
pub fn extract_public_key_from_dg15(
    dg15_bytes: &[u8],
) -> Result<PKey<Public>, DataGroupValidationError> {
    let validated = validate_dg15(dg15_bytes)?;
    let der = validated
        .active_auth_public_key_der
        .as_ref()
        .ok_or(DataGroupValidationError::InvalidAsn1Value)?;
    PKey::public_key_from_der(der.as_slice())
        .map_err(|_| DataGroupValidationError::InvalidAsn1Value)
}

impl std::fmt::Debug for Dg15Validation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Dg15Validation([REDACTED])")
    }
}
