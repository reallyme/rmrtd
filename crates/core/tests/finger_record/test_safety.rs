// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::corpus::{TestError, TestResult};
use rmrtd_core::errors::{DataGroupValidationError, FingerErrorReason as R};
use rmrtd_core::models::finger_record::{
    FingerCompression, FingerHeaderView, FingerImageView, FingerPositionCode, FingerRecord,
    FingerRecordView, MAX_FINGER_RECORD_BYTES,
};

#[test]
fn builders_reject_context_mismatch_and_reserved_header_bytes() -> TestResult {
    use rmrtd_core::models::finger_record::{
        FINGER_HEADER_BYTES, FINGER_IMAGE_HEADER_BYTES, FingerImage,
    };
    let raw = include_bytes!("../../../../vectors/finger_record/single_fir.bin");
    let view = FingerRecordView::parse(raw)?;
    let first = view.images().first().ok_or(TestError::Fixture)?;
    let image = FingerImage::parse(first.raw(), FingerCompression::Wsq, 8)?;
    let mut header = <&[u8; FINGER_HEADER_BYTES]>::try_from(&raw[..FINGER_HEADER_BYTES])
        .map_err(|_| TestError::Fixture)?
        .to_owned();
    header[29] = 3;
    assert_eq!(
        FingerRecord::new(&header, &[image]).err(),
        Some(R::Compression)
    );
    let mut header =
        <&[u8; FINGER_IMAGE_HEADER_BYTES]>::try_from(&first.raw()[..FINGER_IMAGE_HEADER_BYTES])
            .map_err(|_| TestError::Fixture)?
            .to_owned();
    header[13] = 1;
    assert_eq!(
        FingerImage::new(&header, first.image_bytes(), FingerCompression::Wsq, 8).err(),
        Some(R::Reserved)
    );
    Ok(())
}

#[test]
fn restricted_evidence_owners_erase_and_diagnostics_are_redacted() -> TestResult {
    fn erasing<T: zeroize::ZeroizeOnDrop>() {}
    erasing::<FingerRecord>();
    erasing::<rmrtd_core::models::finger_record::FingerImage>();
    erasing::<rmrtd_core::dg::dg3::Dg3Validation>();
    let raw = include_bytes!("../../../../vectors/finger_record/single_fir.bin");
    let owned = FingerRecord::parse(raw)?;
    let view = owned.view()?;
    assert_ne!(owned.raw().as_ptr(), raw.as_ptr());
    assert_eq!(format!("{owned:?}"), "FingerRecord([REDACTED])");
    assert_eq!(format!("{view:?}"), "FingerRecordView([REDACTED])");
    assert_eq!(
        format!("{:?}", view.header()),
        "FingerHeaderView([REDACTED])"
    );
    assert_eq!(
        format!("{:?}", view.images().first().ok_or(TestError::Fixture)?),
        "FingerImageView([REDACTED])"
    );
    let error = DataGroupValidationError::from(R::ImageEncoding);
    assert_eq!(error.stable_code(), "DG_INVALID_FINGER_RECORD");
    assert!(!error.to_string().contains("synthetic"));
    Ok(())
}
#[test]
fn byte_and_dimension_limits_precede_any_unbounded_allocation() -> TestResult {
    let len = MAX_FINGER_RECORD_BYTES
        .checked_add(1)
        .ok_or(TestError::Fixture)?;
    assert_eq!(
        FingerRecordView::parse(&vec![0; len]).err(),
        Some(R::TooLarge)
    );
    assert_eq!(
        FingerImageView::parse(&vec![0; len], FingerCompression::Wsq, 8).err(),
        Some(R::TooLarge)
    );
    assert_eq!(FingerHeaderView::parse(&[]).err(), Some(R::Truncated));
    Ok(())
}
#[test]
fn position_domains_and_cbeff_side_digit_mapping_are_exact() -> TestResult {
    let expected = [0, 5, 9, 13, 17, 21, 6, 10, 14, 18, 22];
    for value in 0..=255u8 {
        let parsed = FingerPositionCode::try_from(value);
        assert_eq!(parsed.is_ok(), matches!(value,0..=10|13..=15|20..=36));
        if let Ok(position) = parsed {
            assert_eq!(position.code(), value);
            if value <= 10 {
                assert_eq!(position.cbeff_code(), expected[usize::from(value)]);
            }
            position.subtype()?;
        }
    }
    Ok(())
}
proptest::proptest! {
    #[test]fn arbitrary_binary_records_and_images_remain_bounded(data in proptest::collection::vec(proptest::prelude::any::<u8>(),0..4096),depth in proptest::prelude::any::<u8>(),code in 0u8..6){
        let _=FingerRecordView::parse(&data);let _=rmrtd_core::dg::dg3::Dg3View::parse(&data);
        if let Ok(compression)=FingerCompression::try_from(code){let _=FingerImageView::parse(&data,compression,depth);}
    }
    #[test]fn declared_u48_and_u32_sizes_cannot_escape_received_bytes(length in proptest::prelude::any::<u64>(),image_length in proptest::prelude::any::<u32>()){
        let mut raw=include_bytes!("../../../../vectors/finger_record/single_fir.bin").to_vec();let encoded=length.to_be_bytes();raw[8..14].copy_from_slice(&encoded[2..]);raw[32..36].copy_from_slice(&image_length.to_be_bytes());
        if let Ok(view)=FingerRecordView::parse(&raw){proptest::prop_assert_eq!(view.raw(),raw.as_slice());proptest::prop_assert_eq!(view.images().len(),1);}
    }
}
