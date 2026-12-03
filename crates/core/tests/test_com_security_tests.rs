// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::dg::com_version::{LdsVersion, UnicodeVersion};
use rmrtd_core::errors::{DataGroupValidationError, LdsErrorReason};
use rmrtd_core::{ComValidation, DataGroupId, validate_com};

const WIRE: &[u8] = &[
    0x60, 0x14, 0x5F, 1, 4, b'0', b'1', b'0', b'7', 0x5F, 0x36, 6, b'0', b'4', b'0', b'0', b'0',
    b'0', 0x5C, 2, 0x61, 0x75,
];

#[test]
fn independent_encoding_and_ordered_insertion() -> Result<(), DataGroupValidationError> {
    let mut com = ComValidation::new(
        LdsVersion::parse(b"0107")?,
        UnicodeVersion::parse(b"040000")?,
        &[0x61, 0x75],
    )?;
    assert_eq!(com.content_length()?, 20);
    assert_eq!(com.encode()?, WIRE);
    com.insert_data_group(DataGroupId::Dg2)?;
    assert_eq!(com.encode()?, WIRE);
    com.insert_data_group(DataGroupId::Dg3)?;
    assert_eq!(com.data_group_tags_raw(), &[0x61, 0x75, 0x63]);
    let before = com.clone();
    assert_eq!(
        com.insert_data_group(DataGroupId::Sod),
        Err(LdsErrorReason::NotDataGroup)
    );
    assert_eq!(com, before);
    assert_eq!(validate_com(&com.encode()?)?, com);
    Ok(())
}

#[test]
fn every_version_octet_requires_ascii_digits() {
    for position in 0..4 {
        for byte in u8::MIN..=u8::MAX {
            let mut value = *b"1111";
            value[position] = byte;
            assert_eq!(LdsVersion::parse(&value).is_ok(), byte.is_ascii_digit());
        }
    }
    for position in 0..6 {
        for byte in u8::MIN..=u8::MAX {
            let mut value = *b"040000";
            value[position] = byte;
            assert_eq!(UnicodeVersion::parse(&value).is_ok(), byte.is_ascii_digit());
        }
    }
    for value in [b"0001", b"0100", b"0000"] {
        assert_eq!(LdsVersion::parse(value), Err(LdsErrorReason::VersionRange));
    }
    for length in 0..20 {
        if length != 4 {
            assert_eq!(
                LdsVersion::parse(&vec![b'1'; length]),
                Err(LdsErrorReason::VersionLength)
            );
        }
        if length != 6 {
            assert_eq!(
                UnicodeVersion::parse(&vec![b'1'; length]),
                Err(LdsErrorReason::VersionLength)
            );
        }
    }
}

#[test]
fn all_truncations_and_trailing_fields_are_rejected() -> Result<(), LdsErrorReason> {
    for length in 0..WIRE.len() {
        assert!(validate_com(&WIRE[..length]).is_err());
    }
    let mut trailing = WIRE.to_vec();
    trailing.extend_from_slice(&[0x5C, 0]);
    trailing[1] += 2;
    assert_eq!(
        validate_com(&trailing),
        Err(DataGroupValidationError::Lds(LdsErrorReason::TrailingField))
    );
    let mut extra_root = WIRE.to_vec();
    extra_root.extend_from_slice(&[0x60, 0]);
    assert!(validate_com(&extra_root).is_err());
    for (start, end, expected) in [(2, 9, 0x5F01), (9, 18, 0x5F36), (18, 22, 0x5C)] {
        let mut removed = WIRE.to_vec();
        removed.drain(start..end);
        removed[1] =
            u8::try_from(removed.len() - 2).map_err(|_| LdsErrorReason::ArithmeticOverflow)?;
        assert!(validate_com(&removed).is_err(), "missing {expected:x}");
    }
    Ok(())
}

#[test]
fn every_tag_list_octet_is_validated() -> Result<(), DataGroupValidationError> {
    for tag in u8::MIN..=u8::MAX {
        let mut wire = WIRE.to_vec();
        wire[21] = tag;
        let expected = match DataGroupId::from_tag(tag) {
            Ok(DataGroupId::Dg1) => Err(DataGroupValidationError::Lds(
                LdsErrorReason::DuplicateDataGroup,
            )),
            Ok(id) if id.data_group_number().is_some() => Ok(()),
            _ => Err(DataGroupValidationError::Lds(LdsErrorReason::NotDataGroup)),
        };
        assert_eq!(validate_com(&wire).map(|_| ()), expected);
    }
    let parsed = validate_com(WIRE)?;
    assert_eq!(
        ComValidation::new(parsed.version(), parsed.unicode_version(), &[]),
        Err(LdsErrorReason::EmptyInventory)
    );
    assert_eq!(
        ComValidation::new(parsed.version(), parsed.unicode_version(), &[0x61; 17]),
        Err(LdsErrorReason::InventoryTooLarge)
    );
    Ok(())
}

#[test]
fn mandatory_field_order_and_presence_have_precise_errors() -> Result<(), LdsErrorReason> {
    let lds = &WIRE[2..9];
    let unicode = &WIRE[9..18];
    let tags = &WIRE[18..];
    let cases: &[(&[&[u8]], DataGroupValidationError)] = &[
        (
            &[unicode, lds, tags],
            DataGroupValidationError::UnexpectedTag {
                expected: 0x5F01,
                actual: 0x5F36,
            },
        ),
        (
            &[lds, tags],
            DataGroupValidationError::UnexpectedTag {
                expected: 0x5F36,
                actual: 0x5C,
            },
        ),
        (
            &[lds, unicode],
            DataGroupValidationError::MissingRequiredChildTag(0x5C),
        ),
        (
            &[lds, lds, unicode, tags],
            DataGroupValidationError::UnexpectedTag {
                expected: 0x5F36,
                actual: 0x5F01,
            },
        ),
    ];
    for (fields, expected) in cases {
        let body = fields.concat();
        let mut wire = vec![
            0x60,
            u8::try_from(body.len()).map_err(|_| LdsErrorReason::ArithmeticOverflow)?,
        ];
        wire.extend(body);
        assert_eq!(validate_com(&wire), Err(expected.clone()));
    }
    assert_eq!(
        validate_com(&[0x60, 0]),
        Err(DataGroupValidationError::MissingRequiredChildTag(0x5F01))
    );
    let mut wire = WIRE.to_vec();
    wire[0] = 0x61;
    assert_eq!(
        validate_com(&wire),
        Err(DataGroupValidationError::UnexpectedTag {
            expected: 0x60,
            actual: 0x61
        })
    );
    Ok(())
}
