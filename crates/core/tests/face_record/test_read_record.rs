// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{JP2, JPEG, header, image, record};
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::errors::FaceErrorReason as Reason;
use rmrtd_core::models::face_record::{FaceRecord, FaceRecordLengthStatus, FaceRecordView};

#[test]
fn redundant_totals_do_not_truncate_or_expand_image_reads() -> Result<(), Reason> {
    let original = record(&[image(&header(0), &[], JPEG)?, image(&header(1), &[], JP2)?])?;
    let actual = u32::try_from(original.len()).map_err(|_| Reason::ArithmeticOverflow)?;
    for declared in [
        0,
        1,
        13,
        14,
        actual.checked_sub(14).ok_or(Reason::ArithmeticOverflow)?,
        actual.checked_sub(1).ok_or(Reason::ArithmeticOverflow)?,
        actual,
        actual.checked_add(1).ok_or(Reason::ArithmeticOverflow)?,
        u32::MAX,
    ] {
        let mut raw = original.clone();
        raw[8..12].copy_from_slice(&declared.to_be_bytes());
        let owner = FaceRecord::read(&raw)?;
        let parsed = owner.view()?;
        assert_eq!(parsed.declared_length(), declared);
        assert_eq!(parsed.parsed_length(), original.len());
        assert!(parsed.trailing_bytes().is_empty());
        assert_eq!(parsed.images().len(), 2);
        assert_eq!(parsed.images()[0].image_bytes(), JPEG);
        assert_eq!(parsed.images()[1].image_bytes(), JP2);
        assert_eq!(
            parsed.length_status(),
            if declared == actual {
                FaceRecordLengthStatus::Consistent
            } else {
                FaceRecordLengthStatus::Inconsistent
            }
        );
        assert_eq!(
            parsed.validate_declared_length(),
            if declared == actual {
                Ok(())
            } else {
                Err(Reason::RecordLength)
            }
        );
        assert_eq!(
            FaceRecord::parse(&raw).err(),
            (declared != actual).then_some(Reason::RecordLength)
        );
        assert_eq!(owner.raw(), raw);
        assert_eq!(owner.encode_lds()?.as_slice(), raw);
    }
    Ok(())
}
#[test]
fn bdb_remainder_is_distinct_from_total_to_image_consistency() -> Result<(), Reason> {
    let base = record(&[image(&header(0), &[], JPEG)?])?;
    let size = u32::try_from(base.len()).map_err(|_| Reason::ArithmeticOverflow)?;
    for suffix in [&[0][..], &[0xff, 0x7a, 0x41][..], b"FAC\0"] {
        let mut raw = base.clone();
        raw.extend_from_slice(suffix);
        let parsed = FaceRecordView::read(&raw)?;
        assert_eq!(parsed.declared_length(), size);
        assert_eq!(parsed.parsed_length(), base.len());
        assert_eq!(parsed.length_status(), FaceRecordLengthStatus::Consistent);
        assert_eq!(parsed.trailing_bytes(), suffix);
        assert_eq!(parsed.images()[0].image_bytes(), JPEG);
        assert_eq!(FaceRecord::read(&raw)?.encode_lds()?.as_slice(), raw);
        assert_eq!(
            FaceRecordView::parse(&raw).err(),
            Some(Reason::RecordLength)
        );
        let total = u32::try_from(raw.len()).map_err(|_| Reason::ArithmeticOverflow)?;
        raw[8..12].copy_from_slice(&total.to_be_bytes());
        let parsed = FaceRecordView::read(&raw)?;
        assert_eq!(parsed.length_status(), FaceRecordLengthStatus::Inconsistent);
        assert_eq!(parsed.trailing_bytes(), suffix);
    }
    Ok(())
}
#[test]
fn actual_image_boundaries_and_counts_still_control_reading() -> Result<(), Reason> {
    let mut raw = record(&[image(&header(0), &[], JPEG)?])?;
    raw[8..12].copy_from_slice(&0_u32.to_be_bytes());
    let end = raw.len().checked_sub(1).ok_or(Reason::ArithmeticOverflow)?;
    assert_eq!(
        FaceRecordView::parse(&raw[..end]).err(),
        Some(Reason::Truncated)
    );
    raw[12..14].copy_from_slice(&2_u16.to_be_bytes());
    assert_eq!(FaceRecordView::parse(&raw).err(), Some(Reason::Truncated));
    raw[12..14].copy_from_slice(&1_u16.to_be_bytes());
    raw[14..18].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(FaceRecordView::parse(&raw).err(), Some(Reason::Truncated));
    raw[14..18].copy_from_slice(&3_u32.to_be_bytes());
    assert_eq!(FaceRecordView::parse(&raw).err(), Some(Reason::ImageLength));
    Ok(())
}
#[test]
fn shortened_image_block_leaves_the_unconsumed_byte_outside_the_image() -> Result<(), Reason> {
    let mut raw = record(&[image(&header(0), &[], JPEG)?])?;
    let image_length = u32::try_from(
        raw.len()
            .checked_sub(15)
            .ok_or(Reason::ArithmeticOverflow)?,
    )
    .map_err(|_| Reason::ArithmeticOverflow)?;
    raw[14..18].copy_from_slice(&image_length.to_be_bytes());
    let parsed = FaceRecordView::read(&raw)?;
    let end = JPEG
        .len()
        .checked_sub(1)
        .ok_or(Reason::ArithmeticOverflow)?;
    assert_eq!(parsed.images()[0].image_bytes(), &JPEG[..end]);
    assert_eq!(parsed.trailing_bytes(), &JPEG[end..]);
    assert_eq!(parsed.length_status(), FaceRecordLengthStatus::Inconsistent);
    Ok(())
}

#[test]
fn bounded_reading_preserves_every_metadata_octet() -> Result<(), Reason> {
    let original = record(&[image(&header(0), &[], JPEG)?])?;
    for offset in 20..46 {
        for value in 0..=u8::MAX {
            let mut raw = original.clone();
            raw[offset] = value;
            let owner = FaceRecord::read(&raw)?;
            let view = owner.view()?;
            assert_eq!(view.images()[0].image_bytes(), JPEG);
            assert_eq!(view.raw(), raw);
            assert_eq!(owner.encode_lds()?.as_slice(), raw);
        }
    }
    Ok(())
}
#[test]
fn semantic_checks_are_explicit_and_do_not_change_the_read_image() -> Result<(), Reason> {
    let original = record(&[image(&header(0), &[], JPEG)?])?;
    for (offset, value, reason) in [
        (28, 255, Reason::Pose),
        (31, 255, Reason::PoseUncertainty),
        (44, 1, Reason::Quality),
        (34, 99, Reason::ImageType),
        (35, 99, Reason::ImageEncoding),
        (37, 0, Reason::Dimensions),
        (40, 99, Reason::ColourSpace),
        (41, 99, Reason::SourceType),
        (20, 99, Reason::Sex),
        (21, 9, Reason::EyeColour),
        (22, 9, Reason::HairColour),
        (23, 255, Reason::Properties),
        (26, 99, Reason::Expression),
    ] {
        let mut raw = original.clone();
        raw[offset] = value;
        let read = FaceRecordView::read(&raw)?;
        assert_eq!(read.images()[0].image_bytes(), JPEG);
        assert_eq!(read.validate_metadata(), Err(reason));
        assert_eq!(FaceRecordView::parse(&raw).err(), Some(reason));
    }
    let mut raw = original;
    raw[28..34].fill(255);
    let read = FaceRecordView::read(&raw)?;
    assert_eq!(read.images()[0].header().pose().angle_degrees(), [None; 3]);
    assert_eq!(
        read.images()[0].header().pose().uncertainty_degrees(),
        [None; 3]
    );
    Ok(())
}
