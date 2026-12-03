// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{envelope, names, one, tlv};
use rmrtd_core::dg::{dg11::validate_dg11, dg12::validate_dg12};
use rmrtd_core::errors::{DataGroupValidationError, DetailErrorReason};
#[test]
fn empty_tag_lists_are_valid_but_tag_list_is_required() -> Result<(), DataGroupValidationError> {
    assert!(validate_dg11(&envelope(0x6b, &[], &[])?).is_ok());
    assert!(validate_dg12(&envelope(0x6c, &[], &[])?).is_ok());
    assert_eq!(
        validate_dg11(&tlv(0x6b, &[])?).err(),
        Some(DataGroupValidationError::MissingRequiredChildTag(0x5c))
    );
    Ok(())
}
#[test]
fn duplicate_unknown_missing_extra_and_out_of_order_fields_are_rejected()
-> Result<(), DataGroupValidationError> {
    for (declared, fields, reason) in [
        (
            vec![0x5f10, 0x5f10],
            vec![(0x5f10, b"A".to_vec()), (0x5f10, b"B".to_vec())],
            DetailErrorReason::DuplicateField,
        ),
        (
            vec![0x5f7f],
            vec![(0x5f7f, b"A".to_vec())],
            DetailErrorReason::UnknownField,
        ),
        (vec![0x5f10], vec![], DetailErrorReason::FieldCount),
        (
            vec![],
            vec![(0x5f10, b"A".to_vec())],
            DetailErrorReason::FieldCount,
        ),
        (
            vec![0x5f10, 0x5f11],
            vec![(0x5f11, b"A".to_vec()), (0x5f10, b"B".to_vec())],
            DetailErrorReason::FieldOrder,
        ),
    ] {
        assert_eq!(
            validate_dg11(&envelope(0x6b, &declared, &fields)?).err(),
            Some(reason.into())
        );
    }
    Ok(())
}
#[test]
fn containers_cannot_substitute_for_unrelated_fields() -> Result<(), DataGroupValidationError> {
    let body = names(0x5f0f, &[b"ALPHA"])?;
    assert_eq!(
        validate_dg11(&envelope(0x6b, &[0x5f10], &[(0xa0, body)])?).err(),
        Some(DetailErrorReason::UnexpectedContainer.into())
    );
    assert_eq!(
        validate_dg12(&envelope(0x6c, &[0x5f1a], &[(0x5f1a, b"ALPHA".to_vec())])?).err(),
        Some(DetailErrorReason::NameContainerRequired.into())
    );
    Ok(())
}
#[test]
fn repeated_names_require_exact_tags_counts_and_no_trailing_bytes()
-> Result<(), DataGroupValidationError> {
    for (body, reason) in [
        (
            [tlv(2, &[1])?, tlv(0x5f10, b"ALPHA")?].concat(),
            DetailErrorReason::UnexpectedNameTag,
        ),
        (
            [tlv(2, &[0])?, tlv(0x5f0f, b"ALPHA")?].concat(),
            DetailErrorReason::CountMismatch,
        ),
        (tlv(2, &[2])?, DetailErrorReason::CountMismatch),
        (
            [tlv(2, &[0, 1])?, tlv(0x5f0f, b"ALPHA")?].concat(),
            DetailErrorReason::CountLength,
        ),
        (
            [names(0x5f0f, &[b"ALPHA"])?, vec![0, 0]].concat(),
            DetailErrorReason::CountMismatch,
        ),
    ] {
        assert_eq!(
            validate_dg11(&envelope(0x6b, &[0x5f0f], &[(0xa0, body)])?).err(),
            Some(reason.into())
        );
    }
    Ok(())
}
#[test]
fn constructed_and_logical_name_declarations_identify_same_field()
-> Result<(), DataGroupValidationError> {
    for tag in [0xa0, 0x5f0f] {
        validate_dg11(&envelope(
            0x6b,
            &[tag],
            &[(0xa0, names(0x5f0f, &[b"ALPHA"])?)],
        )?)?;
    }
    assert_eq!(
        validate_dg11(&envelope(0x6b, &[0xa0, 0x5f0f], &[])?).err(),
        Some(DetailErrorReason::DuplicateField.into())
    );
    Ok(())
}
#[test]
fn zero_and_maximum_byte_counts_are_supported() -> Result<(), DataGroupValidationError> {
    for count in [0, 1, 63, 64, 255] {
        let items = vec![b"ALPHA".as_slice(); count];
        let parsed = validate_dg11(&envelope(
            0x6b,
            &[0x5f0f],
            &[(0xa0, names(0x5f0f, &items)?)],
        )?)?;
        assert_eq!(
            parsed.expose_secret_other_names().map(<[_]>::len),
            Some(count)
        );
    }
    Ok(())
}
#[test]
fn every_truncated_envelope_and_trailing_outer_data_fail() -> Result<(), DataGroupValidationError> {
    let wire = one(0x6c, 0x5f19, b"AUTHORITY")?;
    for length in 0..wire.len() {
        assert!(validate_dg12(&wire[..length]).is_err());
    }
    let mut trailing = wire;
    trailing.extend_from_slice(&[0x6c, 0]);
    assert!(validate_dg12(&trailing).is_err());
    Ok(())
}

#[test]
fn top_level_dispatch_uses_the_schema_bound_for_maximum_name_lists()
-> Result<(), DataGroupValidationError> {
    for (root, name) in [(0x6b, 0x5f0f), (0x6c, 0x5f1a)] {
        let items = vec![b"ALPHA".as_slice(); 255];
        let wire = envelope(root, &[name], &[(0xa0, names(name, &items)?)])?;
        let parsed = rmrtd_core::parse_data_group(&wire)?;
        assert_eq!(
            parsed.kind.tag(),
            u8::try_from(root).map_err(|_| DetailErrorReason::ArithmeticOverflow)?
        );
    }
    Ok(())
}
