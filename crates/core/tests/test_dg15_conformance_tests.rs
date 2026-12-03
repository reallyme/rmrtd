// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use openssl::ec::{EcGroup, EcKey};
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use rmrtd_core::DataGroupValidationError;
use rmrtd_core::dg::dg15::{
    DG15_TAG, Dg15PublicKeyKind, extract_public_key_from_dg15, validate_dg15,
};

fn encode_der_length(len: usize) -> Vec<u8> {
    if len <= 0x7F {
        return vec![len as u8];
    }

    let bytes = len.to_be_bytes();
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len() - 1);
    let mut out = Vec::with_capacity(1 + bytes.len() - start);
    out.push(0x80 | ((bytes.len() - start) as u8));
    out.extend_from_slice(&bytes[start..]);
    out
}

fn dg15_tlv(spki_der: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + spki_der.len());
    out.push(DG15_TAG as u8);
    out.extend_from_slice(&encode_der_length(spki_der.len()));
    out.extend_from_slice(spki_der);
    out
}

#[test]
fn dg15_detects_ecdsa_public_key_like_swift() -> Result<(), DataGroupValidationError> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).map_err(|_| {
        DataGroupValidationError::InvalidContent(
            rmrtd_core::errors::ValidationContext::EcGroupBuildFailure,
        )
    })?;
    let ec_key = EcKey::generate(&group).map_err(|_| {
        DataGroupValidationError::InvalidContent(
            rmrtd_core::errors::ValidationContext::EcKeyGenerationFailure,
        )
    })?;
    let signing_key = PKey::from_ec_key(ec_key).map_err(|_| {
        DataGroupValidationError::InvalidContent(
            rmrtd_core::errors::ValidationContext::EcKeyWrappingFailure,
        )
    })?;
    let spki = signing_key.public_key_to_der().map_err(|_| {
        DataGroupValidationError::InvalidContent(
            rmrtd_core::errors::ValidationContext::EcSpkiEncodeFailure,
        )
    })?;

    let dg15 = dg15_tlv(&spki);
    let parsed = validate_dg15(&dg15)?;
    assert_eq!(parsed.public_key_kind, Some(Dg15PublicKeyKind::Ecdsa));
    assert!(parsed.has_ecdsa_public_key);
    assert!(!parsed.has_rsa_public_key);
    assert!(parsed.active_auth_public_key_der.is_some());

    let extracted = extract_public_key_from_dg15(&dg15)?;
    assert_eq!(extracted.id(), openssl::pkey::Id::EC);
    Ok(())
}

#[test]
fn dg15_detects_rsa_public_key_like_swift() -> Result<(), DataGroupValidationError> {
    let rsa = Rsa::generate(2048).map_err(|_| {
        DataGroupValidationError::InvalidContent(
            rmrtd_core::errors::ValidationContext::RsaKeyGenerationFailure,
        )
    })?;
    let signing_key = PKey::from_rsa(rsa).map_err(|_| {
        DataGroupValidationError::InvalidContent(
            rmrtd_core::errors::ValidationContext::RsaKeyWrappingFailure,
        )
    })?;
    let spki = signing_key.public_key_to_der().map_err(|_| {
        DataGroupValidationError::InvalidContent(
            rmrtd_core::errors::ValidationContext::RsaSpkiEncodeFailure,
        )
    })?;

    let dg15 = dg15_tlv(&spki);
    let parsed = validate_dg15(&dg15)?;
    assert_eq!(parsed.public_key_kind, Some(Dg15PublicKeyKind::Rsa));
    assert!(!parsed.has_ecdsa_public_key);
    assert!(parsed.has_rsa_public_key);
    assert!(parsed.active_auth_public_key_der.is_some());

    let extracted = extract_public_key_from_dg15(&dg15)?;
    assert_eq!(extracted.id(), openssl::pkey::Id::RSA);
    Ok(())
}

#[test]
fn dg15_rejects_unparseable_subject_public_key_info() {
    let dg15 = dg15_tlv(&[0x30, 0]);
    assert_eq!(
        validate_dg15(&dg15).err(),
        Some(DataGroupValidationError::InvalidAsn1Value)
    );
}

#[test]
fn dg15_extract_public_key_returns_typed_error_for_unparseable_key() {
    let invalid_body = [0x30_u8, 0x00];
    let dg15 = dg15_tlv(&invalid_body);
    let extracted = extract_public_key_from_dg15(&dg15);
    assert!(matches!(
        extracted,
        Err(DataGroupValidationError::InvalidAsn1Value)
    ));
}

#[test]
fn dg15_rejects_payload_above_hard_limit() {
    let oversized = vec![0xAA_u8; (4 * 1024) + 1];
    let dg15 = dg15_tlv(&oversized);
    let parsed = validate_dg15(&dg15);
    assert!(matches!(
        parsed,
        Err(DataGroupValidationError::LengthAboveMaximum {
            field: rmrtd_core::errors::ValidationContext::Dg15Payload,
            ..
        })
    ));
}
