// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::{CardAccess, CardAccessError, PaceInfo, SecurityInfo};

// Every caller supplies a bounded static fixture and a single-octet identifier.
// A construction failure must fail the test rather than substitute a malformed value.
#[allow(clippy::expect_used)]
fn tlv(tag: &[u8], value: &[u8]) -> Vec<u8> {
    let identifier = <&[u8; 1]>::try_from(tag).expect("static single-octet test identifier");
    rmrtd_core::dg::encoding::encode_lds_envelope(u32::from(identifier[0]), value)
        .expect("bounded static test encoding")
        .to_vec()
}
fn oid_tlv(oid: &str) -> Result<Vec<u8>, CardAccessError> {
    rmrtd_core::encode_oid_der(oid)
        .map_err(|_| CardAccessError::InvalidAsn1(rmrtd_core::errors::ErrorReason::InvalidInput))
}

fn integer_tlv(value: u8) -> Vec<u8> {
    tlv(&[0x02], &[value])
}

#[test]
fn card_access_parses_first_pace_info_like_swift() -> Result<(), CardAccessError> {
    let pace_security_info = {
        let oid = oid_tlv(PaceInfo::ID_PACE_ECDH_IM_AES_CBC_CMAC_192)?;
        let version = integer_tlv(2);
        let parameter_id = integer_tlv(11);
        let mut body = Vec::new();
        body.extend_from_slice(&oid);
        body.extend_from_slice(&version);
        body.extend_from_slice(&parameter_id);
        tlv(&[0x30], &body)
    };

    let card_access_der = tlv(&[0x31], &pace_security_info);
    let card_access = CardAccess::parse(&card_access_der)?;

    assert_eq!(card_access.security_infos().len(), 1);
    let pace = card_access.pace_info().ok_or(CardAccessError::InvalidAsn1(
        rmrtd_core::errors::ErrorReason::InvalidInput,
    ))?;
    assert_eq!(
        pace.object_identifier(),
        PaceInfo::ID_PACE_ECDH_IM_AES_CBC_CMAC_192
    );
    assert_eq!(pace.version(), 2);
    assert_eq!(pace.parameter_id_i32(), Some(11));

    Ok(())
}

#[test]
fn card_access_ignores_unknown_security_info_like_swift() -> Result<(), CardAccessError> {
    let unknown_security_info = {
        let oid = oid_tlv("1.2.3.4.5")?;
        let required_data = integer_tlv(1);
        let mut body = Vec::new();
        body.extend_from_slice(&oid);
        body.extend_from_slice(&required_data);
        tlv(&[0x30], &body)
    };

    let card_access_der = tlv(&[0x31], &unknown_security_info);
    let card_access = CardAccess::parse(&card_access_der)?;

    assert!(card_access.security_infos().is_empty());
    assert!(card_access.pace_info().is_none());

    Ok(())
}

#[test]
fn card_access_returns_typed_error_for_invalid_asn1() {
    let invalid = [0x31_u8, 0x03, 0x30, 0x02];
    let parsed = CardAccess::parse(&invalid);
    assert!(matches!(parsed, Err(CardAccessError::Validation(_))));
}

#[test]
fn card_access_rejects_non_set_root_container() {
    let empty_sequence = [0x30_u8, 0x00];
    let parsed = CardAccess::parse(&empty_sequence);
    assert!(matches!(parsed, Err(CardAccessError::Validation(_))));
}

#[test]
fn card_access_can_hold_multiple_security_infos() -> Result<(), CardAccessError> {
    let pace_security_info = {
        let oid = oid_tlv(PaceInfo::ID_PACE_DH_IM_AES_CBC_CMAC_128)?;
        let version = integer_tlv(2);
        let parameter_id = integer_tlv(1);
        let mut body = Vec::new();
        body.extend_from_slice(&oid);
        body.extend_from_slice(&version);
        body.extend_from_slice(&parameter_id);
        tlv(&[0x30], &body)
    };

    let aa_security_info = {
        let oid = oid_tlv(SecurityInfo::ID_AA_OID)?;
        let version = integer_tlv(1);
        let sig_alg_oid = oid_tlv(SecurityInfo::ECDSA_PLAIN_SHA256_OID)?;
        let mut body = Vec::new();
        body.extend_from_slice(&oid);
        body.extend_from_slice(&version);
        body.extend_from_slice(&sig_alg_oid);
        tlv(&[0x30], &body)
    };

    let mut set_body = Vec::new();
    set_body.extend_from_slice(&pace_security_info);
    set_body.extend_from_slice(&aa_security_info);
    let card_access_der = tlv(&[0x31], &set_body);

    let card_access = CardAccess::parse(&card_access_der)?;
    assert_eq!(card_access.security_infos().len(), 2);
    assert!(card_access.pace_info().is_some());

    Ok(())
}

#[test]
fn card_access_deduplicates_identical_security_info_entries() -> Result<(), CardAccessError> {
    let pace_security_info = {
        let oid = oid_tlv(PaceInfo::ID_PACE_ECDH_IM_AES_CBC_CMAC_128)?;
        let version = integer_tlv(2);
        let parameter_id = integer_tlv(9);
        let mut body = Vec::new();
        body.extend_from_slice(&oid);
        body.extend_from_slice(&version);
        body.extend_from_slice(&parameter_id);
        tlv(&[0x30], &body)
    };

    let mut set_body = Vec::new();
    set_body.extend_from_slice(&pace_security_info);
    set_body.extend_from_slice(&pace_security_info);
    let card_access_der = tlv(&[0x31], &set_body);

    let card_access = CardAccess::parse(&card_access_der)?;
    assert_eq!(card_access.security_infos().len(), 1);
    assert!(card_access.pace_info().is_some());

    Ok(())
}
