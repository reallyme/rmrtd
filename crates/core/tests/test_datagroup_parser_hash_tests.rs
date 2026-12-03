// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::{
    DataGroupId, DataGroupValidationError, DataGroupValidationResult, PassportValidationError,
    compare_data_group_hash, compute_and_compare_data_group_hash, data_group_name_by_tag,
    parse_data_group,
};
use sha2::{Digest, Sha256};

fn sample_valid_dg1() -> Vec<u8> {
    let mut mrz = vec![b'<'; 88];
    mrz[0..2].copy_from_slice(b"P<");
    mrz[2..5].copy_from_slice(b"UTO");
    mrz[5..44].copy_from_slice(b"ERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<");
    mrz[44..53].copy_from_slice(b"L898902C3");
    mrz[53] = b'6';
    mrz[54..57].copy_from_slice(b"UTO");
    mrz[57..63].copy_from_slice(b"740812");
    mrz[63] = b'2';
    mrz[64] = b'F';
    mrz[65..71].copy_from_slice(b"120415");
    mrz[71] = b'9';
    mrz[72..86].copy_from_slice(b"ZE184226B<<<<<");
    mrz[86] = b'1';
    mrz[87] = b'0';

    let mut dg1 = vec![0x61_u8, 0x5B, 0x5F, 0x1F, 0x58];
    dg1.extend_from_slice(&mrz);
    dg1
}

#[test]
fn parser_maps_known_tags_to_names() -> Result<(), DataGroupValidationError> {
    assert_eq!(data_group_name_by_tag(0x61)?, "DG1");
    assert_eq!(data_group_name_by_tag(0x75)?, "DG2");
    assert_eq!(data_group_name_by_tag(0x77)?, "SOD");
    Ok(())
}

#[test]
fn parser_rejects_unknown_tag_with_typed_error() {
    let result = data_group_name_by_tag(0x99);
    assert!(matches!(
        result,
        Err(DataGroupValidationError::UnknownTag(0x99))
    ));
}

#[test]
fn parser_dispatches_to_dg1_validator() -> Result<(), DataGroupValidationError> {
    let dg1 = sample_valid_dg1();
    let parsed = parse_data_group(&dg1)?;
    assert_eq!(parsed.kind, DataGroupId::Dg1);
    assert!(matches!(
        parsed.result,
        DataGroupValidationResult::Dg1(validation) if validation.mrz_length() == 88
    ));
    Ok(())
}

#[test]
fn parser_rejects_general_lds_nesting_depth_above_policy_limit() {
    // Root DG1 depth is 0; thirteen wrappers push leaf depth above general LDS max (12).
    let mut node = vec![0x04_u8, 0x00];
    for _ in 0..13 {
        let mut wrapped = vec![0xA0_u8];
        wrapped.push(node.len() as u8);
        wrapped.extend_from_slice(&node);
        node = wrapped;
    }
    let mut dg1 = vec![0x61_u8, node.len() as u8];
    dg1.extend_from_slice(&node);

    let result = parse_data_group(&dg1);
    assert!(matches!(
        result,
        Err(DataGroupValidationError::BerTlv(
            rmrtd_core::errors::BerTlvErrorReason::DepthExceeded
        ))
    ));
}

#[test]
fn parser_rejects_recognized_unsupported_groups() {
    for tag in [0x66, 0x68, 0x69, 0x6A, 0x6D, 0x70] {
        assert!(matches!(
            parse_data_group(&[tag, 0]),
            Err(DataGroupValidationError::UnsupportedDataGroup)
        ));
    }
}

#[test]
fn data_group_id_swift_parity_name_and_lookup() -> Result<(), DataGroupValidationError> {
    assert_eq!(DataGroupId::Com.name(), "COM");
    assert_eq!(DataGroupId::Dg1.name(), "DG1");
    assert_eq!(DataGroupId::Sod.name(), "SOD");
    assert_eq!(DataGroupId::Unknown.name(), "Unknown");

    assert_eq!(DataGroupId::from_name("COM"), DataGroupId::Com);
    assert_eq!(DataGroupId::from_name("DG16"), DataGroupId::Dg16);
    assert_eq!(DataGroupId::from_name("SOD"), DataGroupId::Sod);
    assert_eq!(DataGroupId::from_name("invalid"), DataGroupId::Unknown);

    assert_eq!(DataGroupId::from_tag(0x60)?, DataGroupId::Com);
    assert_eq!(DataGroupId::from_tag(0x77)?, DataGroupId::Sod);
    assert!(matches!(
        DataGroupId::from_tag(0x99),
        Err(DataGroupValidationError::UnknownTag(0x99))
    ));
    Ok(())
}

#[test]
fn data_group_id_swift_parity_file_id_tags() {
    assert_eq!(DataGroupId::Com.file_id_tag(), Some([0x01, 0x1E]));
    assert_eq!(DataGroupId::Dg2.file_id_tag(), Some([0x01, 0x02]));
    assert_eq!(DataGroupId::Dg14.file_id_tag(), Some([0x01, 0x0E]));
    assert_eq!(DataGroupId::Sod.file_id_tag(), Some([0x01, 0x1D]));
    assert_eq!(DataGroupId::Unknown.file_id_tag(), None);
}

#[test]
fn data_group_hash_reports_match_for_equal_hashes() -> Result<(), PassportValidationError> {
    let dg1 = [0x61_u8, 0x06, 0x5F, 0x1F, 0x03, b'A', b'B', b'C'];
    let expected = Sha256::digest(dg1);

    let comparison = compute_and_compare_data_group_hash(
        "DG1",
        "2.16.840.1.101.3.4.2.1",
        expected.as_slice(),
        &dg1,
    )?;

    assert_eq!(comparison.id, "DG1");
    assert!(comparison.is_match);
    Ok(())
}

#[test]
fn data_group_hash_reports_mismatch_for_different_hashes() {
    let comparison = compare_data_group_hash("DG2", &[0x00, 0x01], &[0x00, 0x02]);
    assert_eq!(comparison.id, "DG2");
    assert!(!comparison.is_match);
}

#[test]
fn data_group_hash_rejects_unsupported_digest_oid() {
    let dg = [0x61_u8, 0x00];
    let result = compute_and_compare_data_group_hash("DG1", "1.2.3", &[0x00], &dg);
    assert!(matches!(
        result,
        Err(PassportValidationError::UnsupportedSodDigestAlgorithm(_))
    ));
}
