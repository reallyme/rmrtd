// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::corpus::{TestError, TestResult, bytes, load};
use rmrtd_core::dg::biometric::{
    BiometricDataGroup, BiometricEncoding, BiometricKind, BiometricTemplate,
};
use rmrtd_core::dg::dg3::{Dg3View, validate_dg3};
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::errors::{DataGroupValidationError, FingerErrorReason as R};
use rmrtd_core::models::finger_record::FingerRecordView;
use rmrtd_core::models::image_inspection::ImageInspectionPolicy;

#[test]
fn common_subtype_retains_only_equal_side_and_digit_selectors() -> TestResult {
    let base = include_bytes!("../../../../vectors/finger_record/single_fir.bin");
    for (positions, expected) in [([2, 3], 1), ([2, 7], 8), ([1, 6], 4), ([0, 2], 0)] {
        let mut raw = base.to_vec();
        raw[18] = 2;
        raw[36] = positions[0];
        let mut second = base[32..].to_vec();
        second[4] = positions[1];
        raw.extend_from_slice(&second);
        let length = u64::try_from(raw.len())
            .map_err(|_| TestError::Fixture)?
            .to_be_bytes();
        raw[8..14].copy_from_slice(&length[2..]);
        assert_eq!(
            FingerRecordView::parse(&raw)?.cbeff_subtype_code()?,
            expected
        );
    }
    Ok(())
}

#[test]
fn iso39794_container_recognition_requires_a_complete_modern_schema()
-> Result<(), DataGroupValidationError> {
    let h = [0x81, 1, 8, 0x82, 1, 9, 0x87, 2, 1, 1, 0x88, 2, 0, 0x28];
    let template = BiometricTemplate::new(
        BiometricKind::Finger,
        &h,
        BiometricEncoding::Iso39794,
        &[0x64, 0],
    )?;
    let group = BiometricDataGroup::new(BiometricKind::Finger, &[template], None)?;
    assert_eq!(
        Dg3View::parse(group.raw()).err(),
        Some(
            rmrtd_core::errors::ModernFingerErrorReason::Common(
                rmrtd_core::errors::CommonBiometricErrorReason::MissingField
            )
            .into()
        )
    );
    Ok(())
}

#[test]
fn every_dg3_truncation_and_appended_suffix_fails_exact_consumption()
-> Result<(), DataGroupValidationError> {
    let raw = include_bytes!("../../../../vectors/finger_record/two_finger_dg3.bin");
    for length in 0..raw.len() {
        assert!(Dg3View::parse(&raw[..length]).is_err());
    }
    let mut appended = raw.to_vec();
    appended.push(0);
    assert!(Dg3View::parse(&appended).is_err());
    Ok(())
}

#[test]
fn two_templates_and_empty_group_preserve_all_received_bytes()
-> Result<(), DataGroupValidationError> {
    let full = include_bytes!("../../../../vectors/finger_record/two_finger_dg3.bin");
    let empty = include_bytes!("../../../../vectors/finger_record/empty_dg3.bin");
    let owned = validate_dg3(full)?;
    assert_eq!(owned.encode_lds()?.as_slice(), full);
    assert_eq!(owned.view()?.records().len(), 2);
    let empty = validate_dg3(empty)?;
    let view = empty.view()?;
    assert_eq!(view.records().len(), 0);
    assert_eq!(
        view.issuer_data(),
        Some(b"public synthetic issuer nonce".as_slice())
    );
    Ok(())
}
fn envelope(raw: &[u8], subtype: u8) -> Result<BiometricDataGroup, DataGroupValidationError> {
    let mut h = vec![0x81, 1, 8, 0x82, 1, subtype];
    h.extend_from_slice(&[0x87, 2, 1, 1, 0x88, 2, 0, 7]);
    let template =
        BiometricTemplate::new(BiometricKind::Finger, &h, BiometricEncoding::Iso19794, raw)?;
    BiometricDataGroup::new(BiometricKind::Finger, &[template], None)
}
#[test]
fn bht_side_digit_and_unspecified_selectors_match_fir() -> Result<(), DataGroupValidationError> {
    let raw = include_bytes!("../../../../vectors/finger_record/single_fir.bin");
    for subtype in [0, 1, 8, 9] {
        assert!(Dg3View::parse(envelope(raw, subtype)?.raw()).is_ok());
    }
    for subtype in [2, 5, 10, 13, 22] {
        assert_eq!(
            Dg3View::parse(envelope(raw, subtype)?.raw()).err(),
            Some(R::Subtype.into())
        );
    }
    Ok(())
}
#[test]
fn a_bit_cannot_hide_multiple_finger_images_or_a_palm() -> Result<(), DataGroupValidationError> {
    let raw = include_bytes!("../../../../vectors/finger_record/single_fir.bin");
    let mut palm = raw.to_vec();
    palm[36] = 21;
    assert_eq!(
        Dg3View::parse(envelope(&palm, 1)?.raw()).err(),
        Some(R::Dg3Image.into())
    );
    let mut two = raw.to_vec();
    two[18] = 2;
    let mut second = raw[32..].to_vec();
    second[4] = 7;
    two.extend_from_slice(&second);
    let len = u64::try_from(two.len())
        .map_err(|_| R::Arithmetic)?
        .to_be_bytes();
    two[8..14].copy_from_slice(&len[2..]);
    assert_eq!(
        Dg3View::parse(envelope(&two, 0)?.raw()).err(),
        Some(R::Dg3Image.into())
    );
    Ok(())
}
#[test]
fn native_inspection_is_explicit_and_checks_grayscale_dimensions() -> TestResult {
    for id in ["encoding_3", "encoding_4"] {
        let row = load()?
            .cases
            .into_iter()
            .find(|r| r.id == id)
            .ok_or(TestError::Fixture)?;
        let raw = bytes(&row.input_hex)?;
        let view = FingerRecordView::parse(&raw)?;
        let image = view.images().first().ok_or(TestError::Fixture)?;
        let report = image.inspect(ImageInspectionPolicy::default())?;
        assert_eq!(report.width(), 2);
        assert_eq!(report.height(), 2);
        assert_eq!(report.components(), 1);
        let mut mismatch = raw;
        mismatch[42] = 3;
        let view = FingerRecordView::parse(&mismatch)?;
        assert_eq!(
            view.images()
                .first()
                .ok_or(TestError::Fixture)?
                .inspect(ImageInspectionPolicy::default())
                .err(),
            Some(R::ImageHeaderMismatch)
        );
    }
    Ok(())
}
#[test]
fn opaque_compressed_payload_is_never_reported_as_decoded_or_inspected() -> TestResult {
    let raw = include_bytes!("../../../../vectors/finger_record/single_fir.bin");
    let view = FingerRecordView::parse(raw)?;
    assert_eq!(
        view.images()
            .first()
            .ok_or(TestError::Fixture)?
            .inspect(ImageInspectionPolicy::default())
            .err(),
        Some(R::UnsupportedInspection)
    );
    Ok(())
}
#[test]
fn received_octets_and_not_reencoded_containers_are_the_hash_input()
-> Result<(), DataGroupValidationError> {
    use sha2::{Digest, Sha256};
    let raw = include_bytes!("../../../../vectors/finger_record/two_finger_dg3.bin");
    let value = validate_dg3(raw)?;
    assert_eq!(Sha256::digest(value.raw()), Sha256::digest(raw));
    let independent = value.clone();
    assert_ne!(independent.raw().as_ptr(), value.raw().as_ptr());
    assert_eq!(independent.raw(), raw);
    Ok(())
}
#[cfg(feature = "host-crypto")]
#[test]
fn the_main_parser_selects_semantic_dg3_and_rejects_empty_body()
-> Result<(), DataGroupValidationError> {
    use rmrtd_core::{DataGroupValidationResult, parse_data_group};
    let raw = include_bytes!("../../../../vectors/finger_record/two_finger_dg3.bin");
    assert!(matches!(
        parse_data_group(raw)?.result,
        DataGroupValidationResult::Dg3(_)
    ));
    assert!(parse_data_group(&[0x63, 0]).is_err());
    Ok(())
}
