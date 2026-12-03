// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{header, tlv};
use rmrtd_core::dg::biometric::{
    BiometricFormat, BiometricKind, BiometricSubtype, HeaderTag, StandardBiometricHeaderView,
};
use rmrtd_core::errors::{BiometricErrorReason as Reason, DataGroupValidationError};
#[test]
fn optional_headers_and_three_byte_type_have_validated_borrowed_views()
-> Result<(), DataGroupValidationError> {
    let mut bytes = header(BiometricFormat::Finger19794)?;
    for (tag, value) in [
        (0x80, vec![1, 1]),
        (0x83, vec![0x20, 0x24, 2, 0x29, 0x23, 0x59, 0x59]),
        (0x85, vec![0x20, 0x24, 1, 1, 0x20, 0x25, 0x12, 0x31]),
        (0x86, vec![0, 1, 2, 3]),
    ] {
        bytes.extend_from_slice(&tlv(tag, &value)?);
    }
    let view = StandardBiometricHeaderView::parse(&bytes, BiometricKind::Finger)?;
    assert_eq!(view.format(), BiometricFormat::Finger19794);
    assert_eq!(view.get(HeaderTag::Creator), Some(&[0, 1, 2, 3][..]));
    for width in 1..=3 {
        let mut fields = vec![0; width];
        if let Some(last) = fields.last_mut() {
            *last = 2;
        };
        let bytes = [
            tlv(0x81, &fields)?,
            tlv(0x87, &[1, 1])?,
            tlv(0x88, &[0, 8])?,
        ]
        .concat();
        StandardBiometricHeaderView::parse(&bytes, BiometricKind::Face)?;
    }
    Ok(())
}
#[test]
fn every_header_field_has_an_exact_supported_width() -> Result<(), DataGroupValidationError> {
    let base = header(BiometricFormat::Face19794)?;
    for (tag, length) in [(0x80, 2_usize), (0x82, 1), (0x83, 7), (0x85, 8), (0x86, 4)] {
        for actual in [0, length.checked_add(1).ok_or(Reason::ArithmeticOverflow)?] {
            let bytes = [base.clone(), tlv(tag, &vec![0; actual])?].concat();
            assert_eq!(
                StandardBiometricHeaderView::parse(&bytes, BiometricKind::Face).err(),
                Some(Reason::HeaderLength.into())
            );
        }
    }
    for value in [&[][..], &[0, 0, 0, 2][..]] {
        let bytes = [tlv(0x81, value)?, base.clone()].concat();
        assert_eq!(
            StandardBiometricHeaderView::parse(&bytes, BiometricKind::Face).err(),
            Some(Reason::HeaderLength.into())
        );
    }
    for tag in [0x87, 0x88] {
        for size in [0, 1, 3] {
            assert_eq!(
                StandardBiometricHeaderView::parse(&tlv(tag, &vec![0; size])?, BiometricKind::Face)
                    .err(),
                Some(Reason::HeaderLength.into())
            );
        }
    }
    Ok(())
}
#[test]
fn duplicates_unknown_fields_missing_formats_and_subtypes_are_rejected()
-> Result<(), DataGroupValidationError> {
    let base = header(BiometricFormat::Face19794)?;
    assert_eq!(
        StandardBiometricHeaderView::parse(
            &[base.clone(), tlv(0x88, &[0, 8])?].concat(),
            BiometricKind::Face
        )
        .err(),
        Some(Reason::DuplicateHeaderField.into())
    );
    assert_eq!(
        StandardBiometricHeaderView::parse(&[base, tlv(0x84, &[])?].concat(), BiometricKind::Face)
            .err(),
        Some(Reason::UnknownHeaderField.into())
    );
    for bytes in [tlv(0x87, &[1, 1])?, tlv(0x88, &[0, 8])?] {
        assert_eq!(
            StandardBiometricHeaderView::parse(&bytes, BiometricKind::Face).err(),
            Some(Reason::MissingHeaderField.into())
        );
    }
    let missing_subtype = [tlv(0x87, &[1, 1])?, tlv(0x88, &[0, 7])?].concat();
    assert_eq!(
        StandardBiometricHeaderView::parse(&missing_subtype, BiometricKind::Finger).err(),
        Some(Reason::MissingHeaderField.into())
    );
    Ok(())
}
#[test]
fn unknown_owner_format_kind_and_patron_version_never_trigger_fallback()
-> Result<(), DataGroupValidationError> {
    for (owner, format) in [(0, 8), (0x101, 0), (0xffff, 8), (0x101, 0xffff)] {
        let bytes = [
            tlv(0x87, &u16::to_be_bytes(owner))?,
            tlv(0x88, &u16::to_be_bytes(format))?,
        ]
        .concat();
        assert_eq!(
            StandardBiometricHeaderView::parse(&bytes, BiometricKind::Face).err(),
            Some(Reason::UnsupportedFormat.into())
        );
    }
    assert_eq!(
        StandardBiometricHeaderView::parse(
            &header(BiometricFormat::Finger19794)?,
            BiometricKind::Face
        )
        .err(),
        Some(Reason::BiometricType.into())
    );
    let bytes = [tlv(0x80, &[1, 2])?, header(BiometricFormat::Face19794)?].concat();
    assert_eq!(
        StandardBiometricHeaderView::parse(&bytes, BiometricKind::Face).err(),
        Some(Reason::HeaderVersion.into())
    );
    Ok(())
}
#[test]
fn every_subtype_byte_has_a_typed_disposition() -> Result<(), DataGroupValidationError> {
    for value in 0..=255_u8 {
        for kind in [
            BiometricKind::Face,
            BiometricKind::Finger,
            BiometricKind::Iris,
        ] {
            let valid = match kind {
                BiometricKind::Face => value == 0,
                BiometricKind::Iris => value <= 2,
                BiometricKind::Finger => value <= 0x16 && value & 3 != 3,
            };
            assert_eq!(BiometricSubtype::from_byte(kind, value).is_ok(), valid);
        }
    }
    assert_eq!(
        BiometricSubtype::from_byte(BiometricKind::Finger, 0x0a),
        Ok(BiometricSubtype::Finger {
            side: rmrtd_core::dg::biometric::Side::Left,
            position: rmrtd_core::dg::biometric::FingerPosition::Index
        })
    );
    Ok(())
}
#[test]
fn packed_dates_require_valid_calendars_times_and_order() -> Result<(), DataGroupValidationError> {
    for (tag, value) in [
        (0x83, vec![0x20, 0x23, 2, 0x29, 0, 0, 0]),
        (0x83, vec![0x20, 0x24, 1, 1, 0x24, 0, 0]),
        (0x83, vec![0x20, 0x24, 1, 1, 0, 0, 0x60]),
        (0x83, vec![0x2a, 0x24, 1, 1, 0, 0, 0]),
        (0x85, vec![0x20, 0x25, 1, 1, 0x20, 0x24, 1, 1]),
    ] {
        let bytes = [header(BiometricFormat::Face19794)?, tlv(tag, &value)?].concat();
        assert_eq!(
            StandardBiometricHeaderView::parse(&bytes, BiometricKind::Face).err(),
            Some(Reason::HeaderDate.into())
        );
    }
    Ok(())
}
