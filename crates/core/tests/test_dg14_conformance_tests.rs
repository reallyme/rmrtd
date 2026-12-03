// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use openssl::ec::{EcGroup, EcKey};
use openssl::nid::Nid;
use openssl::pkey::PKey;
use rmrtd_core::dg::dg14::validate_dg14;
use rmrtd_core::{DataGroupValidationError, PassportValidationError};

// Every caller supplies a bounded static fixture and a single-octet identifier.
// A construction failure must fail the test rather than substitute a malformed value.
#[allow(clippy::expect_used)]
fn tlv(tag: &[u8], value: &[u8]) -> Vec<u8> {
    let identifier = <&[u8; 1]>::try_from(tag).expect("static single-octet test identifier");
    rmrtd_core::dg::encoding::encode_lds_envelope(u32::from(identifier[0]), value)
        .expect("bounded static test encoding")
        .to_vec()
}
#[allow(clippy::expect_used)]
fn oid_tlv(oid: &str) -> Vec<u8> {
    rmrtd_core::encode_oid_der(oid).expect("fixed valid test OID")
}

fn integer_tlv(value: u8) -> Vec<u8> {
    tlv(&[0x02], &[value])
}

fn build_security_info_sequence(
    oid: &str,
    required_data: &[u8],
    optional_data: Option<&[u8]>,
) -> Vec<u8> {
    let mut seq = Vec::new();
    seq.extend_from_slice(&oid_tlv(oid));
    seq.extend_from_slice(required_data);
    if let Some(opt) = optional_data {
        seq.extend_from_slice(opt);
    }
    tlv(&[0x30], &seq)
}

fn build_dg14(children: &[Vec<u8>]) -> Vec<u8> {
    let mut set_value = Vec::new();
    for child in children {
        set_value.extend_from_slice(child);
    }
    let set = tlv(&[0x31], &set_value);
    tlv(&[0x6E], &set)
}

fn deeply_nested_tlv_with_root(root_tag: u8, wrappers: usize) -> Vec<u8> {
    let mut node = tlv(&[0x04], &[]);
    for _ in 0..wrappers {
        node = tlv(&[0xA0], &node);
    }
    tlv(&[root_tag], &node)
}

#[test]
fn parses_dg14_and_counts_security_info_variants() -> Result<(), PassportValidationError> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).map_err(|_| {
        PassportValidationError::InvalidField {
            field: rmrtd_core::errors::ValidationContext::TestSetup,
            reason: rmrtd_core::errors::ErrorReason::InvalidInput,
        }
    })?;
    let ec_key = EcKey::generate(&group).map_err(|_| PassportValidationError::InvalidField {
        field: rmrtd_core::errors::ValidationContext::TestSetup,
        reason: rmrtd_core::errors::ErrorReason::InvalidInput,
    })?;
    let pub_key = PKey::from_ec_key(ec_key)
        .and_then(|k| k.public_key_to_der())
        .map_err(|_| PassportValidationError::InvalidField {
            field: rmrtd_core::errors::ValidationContext::TestSetup,
            reason: rmrtd_core::errors::ErrorReason::InvalidInput,
        })?;

    let capk =
        build_security_info_sequence("0.4.0.127.0.7.2.2.1.2", &pub_key, Some(&integer_tlv(1)));
    let cai = build_security_info_sequence(
        "0.4.0.127.0.7.2.2.3.2.2",
        &integer_tlv(1),
        Some(&integer_tlv(2)),
    );
    let pace = build_security_info_sequence(
        "0.4.0.127.0.7.2.2.4.2.2",
        &integer_tlv(2),
        Some(&integer_tlv(12)),
    );
    let aa = build_security_info_sequence(
        "2.23.136.1.1.5",
        &integer_tlv(1),
        Some(&oid_tlv("0.4.0.127.0.7.1.1.4.1.3")),
    );
    let ta = build_security_info_sequence("0.4.0.127.0.7.2.2.2", &integer_tlv(1), None);

    let dg14 = build_dg14(&[capk, cai, pace, aa, ta]);
    let parsed =
        validate_dg14(&dg14).map_err(|source| PassportValidationError::DataGroupValidation {
            group: rmrtd_core::DataGroupId::Dg14,
            source,
        })?;

    assert!(parsed.payload_length() > 0);
    assert_eq!(parsed.security_info_count(), 5);
    assert_eq!(parsed.chip_authentication_public_key_info_count(), 1);
    assert_eq!(parsed.chip_authentication_info_count(), 1);
    assert_eq!(parsed.pace_info_count(), 1);
    assert_eq!(parsed.active_authentication_info_count(), 1);
    assert_eq!(parsed.terminal_authentication_info_count(), 1);
    Ok(())
}

#[test]
fn ignores_unknown_security_info_oid_like_swift() -> Result<(), DataGroupValidationError> {
    let unknown = build_security_info_sequence("1.2.3.4.5", &integer_tlv(1), None);
    let dg14 = build_dg14(&[unknown]);
    let parsed = validate_dg14(&dg14)?;
    assert_eq!(parsed.security_info_count(), 0);
    Ok(())
}

#[test]
fn rejects_malformed_security_info_entries() -> Result<(), DataGroupValidationError> {
    let valid_pace = build_security_info_sequence(
        "0.4.0.127.0.7.2.2.4.2.2",
        &integer_tlv(2),
        Some(&integer_tlv(12)),
    );
    let malformed = {
        let oid = oid_tlv("0.4.0.127.0.7.2.2.4.2.2");
        let bad_required = tlv(&[0x02], &[0x80]);
        let mut seq = Vec::new();
        seq.extend_from_slice(&oid);
        seq.extend_from_slice(&bad_required);
        tlv(&[0x30], &seq)
    };
    let dg14 = build_dg14(&[valid_pace, malformed]);
    assert_eq!(
        validate_dg14(&dg14).err(),
        Some(DataGroupValidationError::SecurityInfo(
            rmrtd_core::errors::SecurityInfoErrorReason::Version
        ))
    );
    Ok(())
}

#[test]
fn de_duplicates_identical_security_info_entries_set_semantics()
-> Result<(), DataGroupValidationError> {
    let pace = build_security_info_sequence(
        "0.4.0.127.0.7.2.2.4.2.2",
        &integer_tlv(2),
        Some(&integer_tlv(12)),
    );
    let dg14 = build_dg14(&[pace.clone(), pace]);
    let parsed = validate_dg14(&dg14)?;
    assert_eq!(parsed.security_info_count(), 1);
    assert_eq!(parsed.pace_info_count(), 1);
    Ok(())
}

#[test]
fn rejects_dg14_wrong_top_level_tag() {
    // Keep DER-valid nested structure so tag mismatch is evaluated after structural validation.
    let bad = [0x6D_u8, 0x02, 0x05, 0x00];
    let result = validate_dg14(&bad);
    assert!(matches!(
        result,
        Err(DataGroupValidationError::UnexpectedTag {
            expected: 0x6E,
            actual: 0x6D
        })
    ));
}

#[test]
fn rejects_dg14_malformed_security_info_container() {
    // Malformed SET content: child bytes cannot be decoded as TLV.
    let malformed = [0x6E_u8, 0x03, 0x31, 0x01, 0xFF];
    let result = validate_dg14(&malformed);
    assert!(matches!(
        result,
        Err(DataGroupValidationError::BerTlv(
            rmrtd_core::errors::BerTlvErrorReason::TruncatedTag
        ))
    ));
}

#[test]
fn rejects_dg14_payload_above_hard_limit() {
    // Keep child-count low (<= 64) and DER-valid so payload-size check is what fails.
    let oversized_payload = tlv(&[0x04], &vec![0_u8; (4 * 1024) + 1]);
    let dg14 = tlv(&[0x6E], &oversized_payload);
    let result = validate_dg14(&dg14);
    assert!(matches!(
        result,
        Err(DataGroupValidationError::LengthAboveMaximum {
            field: rmrtd_core::errors::ValidationContext::Dg14Payload,
            ..
        })
    ));
}

#[test]
fn rejects_dg14_when_nesting_depth_exceeds_policy_limit() {
    // Root DG14 depth is 0; twelve wrappers push leaf depth above max 12.
    let too_deep = deeply_nested_tlv_with_root(0x6E, 12);
    let result = validate_dg14(&too_deep);
    assert!(matches!(
        result,
        Err(DataGroupValidationError::BerTlv(
            rmrtd_core::errors::BerTlvErrorReason::DepthExceeded
        ))
    ));
}
