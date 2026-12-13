// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::dg::biometric::{BiometricDataBlockEncoder, BiometricDataGroupView};
use rmrtd_core::dg::dg2::{read_dg2_portrait, validate_dg2};
use rmrtd_core::dg::encoding::encode_lds_envelope;
use rmrtd_core::errors::{
    BiometricErrorReason, DataGroupValidationError as Error, FaceErrorReason,
};
use rmrtd_core::models::face_record::{
    FaceRecord, FaceRecordCodec, FaceRecordLengthStatus, FaceRecordView,
};

const HEADER: &[u8] = &[0x81, 1, 2, 0x82, 1, 0, 0x87, 2, 1, 1, 0x88, 2, 0, 8];
const FAC_TOTAL: std::ops::Range<usize> = 8..12;
const FIRST_POSE_ANGLE: usize = 28;
const JPEG: &[u8] = include_bytes!("../../../vectors/positive/displayed_gray.jpg");

fn envelope(tag: u32, value: &[u8]) -> Result<Vec<u8>, Error> {
    encode_lds_envelope(tag, value).map(|bytes| bytes.to_vec())
}

fn facial_record() -> Result<Vec<u8>, FaceErrorReason> {
    const FIXED_IMAGE_BYTES: usize = 32;
    const RECORD_HEADER_BYTES: usize = 14;
    let image_size = JPEG
        .len()
        .checked_add(FIXED_IMAGE_BYTES)
        .ok_or(FaceErrorReason::ArithmeticOverflow)?;
    let record_size = image_size
        .checked_add(RECORD_HEADER_BYTES)
        .ok_or(FaceErrorReason::ArithmeticOverflow)?;
    let mut raw = b"FAC\x00010\x00".to_vec();
    raw.extend_from_slice(
        &u32::try_from(record_size)
            .map_err(|_| FaceErrorReason::ArithmeticOverflow)?
            .to_be_bytes(),
    );
    raw.extend_from_slice(&1_u16.to_be_bytes());
    raw.extend_from_slice(
        &u32::try_from(image_size)
            .map_err(|_| FaceErrorReason::ArithmeticOverflow)?
            .to_be_bytes(),
    );
    raw.extend_from_slice(&[0; 16]);
    raw.extend_from_slice(&[0, 0, 0, 2, 0, 2, 3, 0, 0, 0, 0, 0]);
    raw.extend_from_slice(JPEG);
    Ok(raw)
}

fn group(header: &[u8], header_tag: u32, block: &[u8]) -> Result<Vec<u8>, Error> {
    let mut body = envelope(header_tag, header)?;
    body.extend_from_slice(block);
    let mut templates = vec![0x02, 0x01, 0x01];
    templates.extend_from_slice(&envelope(0x7f60, &body)?);
    envelope(0x75, &envelope(0x7f61, &templates)?)
}

#[test]
fn exact_bdb_and_fac_lengths_are_independent() -> Result<(), Error> {
    let original = facial_record()?;
    let block = envelope(0x5f2e, &original)?;
    let valid = group(HEADER, 0xa1, &block)?;
    let record = validate_dg2(&valid)?;
    assert_eq!(record.face_records()[0].record().raw(), original);
    assert_eq!(record.image_data().as_slice(), JPEG);
    assert_eq!(read_dg2_portrait(&valid)?, JPEG);

    let total = u32::try_from(original.len()).map_err(|_| FaceErrorReason::ArithmeticOverflow)?;
    for wrong in [total - 1, total + 1] {
        let mut fac = original.clone();
        fac[FAC_TOTAL].copy_from_slice(&wrong.to_be_bytes());
        let block = envelope(0x5f2e, &fac)?;
        let wire = group(HEADER, 0xa1, &block)?;
        let outer = BiometricDataGroupView::parse(&wire)?;
        let evidence = FaceRecordView::read(outer.group().templates()[0].data())?;
        assert_eq!(
            evidence.length_status(),
            FaceRecordLengthStatus::Inconsistent
        );
        assert_eq!(evidence.images()[0].image_bytes(), JPEG);
        assert_eq!(read_dg2_portrait(&wire)?, JPEG);
        assert_eq!(
            validate_dg2(&wire).err(),
            Some(FaceErrorReason::RecordLength.into())
        );
    }

    // The actual image remains byte-for-byte present. Changing only the BDB
    // extent must still fail the outer parser before a face record is exposed.
    assert_eq!(block[2], 0x82);
    for length in [total - 1, total + 1] {
        let mut malformed = block.clone();
        let length = u16::try_from(length).map_err(|_| FaceErrorReason::ArithmeticOverflow)?;
        malformed[3..5].copy_from_slice(&length.to_be_bytes());
        let wire = group(HEADER, 0xa1, &malformed)?;
        assert!(matches!(validate_dg2(&wire), Err(Error::BerTlv(_))));
        assert!(matches!(read_dg2_portrait(&wire), Err(Error::BerTlv(_))));
    }
    Ok(())
}

#[test]
fn bounded_pose_reading_preserves_bytes_that_fail_validation() -> Result<(), Error> {
    let mut fac = facial_record()?;
    fac[FIRST_POSE_ANGLE] = u8::MAX;
    let wire = group(HEADER, 0xa1, &envelope(0x5f2e, &fac)?)?;
    let outer = BiometricDataGroupView::parse(&wire)?;
    let evidence = FaceRecordView::read(outer.group().templates()[0].data())?;
    assert_eq!(
        evidence.images()[0].header().pose().encoded_angles(),
        &[255, 0, 0]
    );
    assert_eq!(evidence.images()[0].image_bytes(), JPEG);
    assert_eq!(evidence.raw(), fac);
    assert_eq!(read_dg2_portrait(&wire)?, JPEG);
    let owned = FaceRecord::read(&fac)?;
    assert_eq!(
        FaceRecordCodec.encode(&owned).err(),
        Some(BiometricErrorReason::DecoderRejected)
    );
    assert_eq!(
        validate_dg2(&wire).err(),
        Some(FaceErrorReason::Pose.into())
    );
    Ok(())
}

#[test]
fn patron_header_and_bdb_format_must_agree_before_decoding() -> Result<(), Error> {
    let fac = facial_record()?;
    let block = envelope(0x5f2e, &fac)?;
    for tag in [0xa0, 0xa2, 0xaf, 0xe0] {
        let wire = group(HEADER, tag, &block)?;
        assert_eq!(
            validate_dg2(&wire).err(),
            Some(BiometricErrorReason::HeaderTemplate.into())
        );
    }

    let mut duplicate = HEADER.to_vec();
    duplicate.extend_from_slice(&[0x88, 2, 0, 0x2a]);
    let wire = group(&duplicate, 0xa1, &block)?;
    assert_eq!(
        validate_dg2(&wire).err(),
        Some(BiometricErrorReason::DuplicateHeaderField.into())
    );

    let missing_owner = &[0x81, 1, 2, 0x88, 2, 0, 8];
    let wire = group(missing_owner, 0xa1, &block)?;
    assert_eq!(
        validate_dg2(&wire).err(),
        Some(BiometricErrorReason::MissingHeaderField.into())
    );

    let wire = group(HEADER, 0xa1, &envelope(0x7f2e, &fac)?)?;
    assert_eq!(
        validate_dg2(&wire).err(),
        Some(BiometricErrorReason::EncodingMismatch.into())
    );
    Ok(())
}
