// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{JP2, JPEG, header, image, record};
use rmrtd_core::dg::biometric::{
    BiometricDataBlockEncoder, BiometricDataGroup, BiometricEncoding, BiometricKind,
    BiometricTemplate,
};
use rmrtd_core::dg::dg2::validate_dg2;
use rmrtd_core::errors::{DataGroupValidationError, FaceErrorReason};
use rmrtd_core::models::face_record::{FaceRecord, FaceRecordCodec};
#[test]
fn dg2_and_injected_codec_preserve_all_templates_and_all_images()
-> Result<(), DataGroupValidationError> {
    let first = record(&[image(&header(0), &[], JPEG)?, image(&header(1), &[], JP2)?])?;
    let second = record(&[image(&header(1), &[], JP2)?])?;
    let face = FaceRecord::parse(&first)?;
    let codec = FaceRecordCodec;
    assert_eq!(codec.encode(&face)?.as_slice(), first);
    let one =
        BiometricTemplate::encode_with(FaceRecord::standard_biometric_header(), &face, &codec)?;
    let two = BiometricTemplate::new(
        BiometricKind::Face,
        FaceRecord::standard_biometric_header(),
        BiometricEncoding::Iso19794,
        &second,
    )?;
    let dg = BiometricDataGroup::new(BiometricKind::Face, &[one, two], None)?;
    let decoded = dg.view()?.group().decode_with(&codec)?;
    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[0].view()?.images().len(), 2);
    let parsed = validate_dg2(dg.raw())?;
    assert_eq!(parsed.nr_images(), 2);
    assert_eq!(parsed.face_records().len(), 2);
    assert_eq!(parsed.face_records()[0].template_index(), 0);
    assert_eq!(parsed.face_records()[1].template_index(), 1);
    assert_eq!(parsed.face_records()[0].record().raw(), first);
    assert_eq!(parsed.face_records()[1].record().raw(), second);
    assert_eq!(parsed.number_of_facial_images(), 2);
    assert_eq!(parsed.image_data().as_slice(), JPEG);
    Ok(())
}
#[test]
fn later_template_failure_and_unsigned_vendor_expression_are_preserved()
-> Result<(), DataGroupValidationError> {
    let mut attrs = header(0);
    attrs[6..8].copy_from_slice(&0x8000_u16.to_be_bytes());
    attrs[5] = 3;
    let first = record(&[image(&attrs, &[], JPEG)?])?;
    let template = BiometricTemplate::new(
        BiometricKind::Face,
        FaceRecord::standard_biometric_header(),
        BiometricEncoding::Iso19794,
        &first,
    )?;
    let valid =
        BiometricDataGroup::new(BiometricKind::Face, std::slice::from_ref(&template), None)?;
    let parsed = validate_dg2(valid.raw())?;
    assert_eq!(parsed.expression(), 0x8000);
    assert_eq!(parsed.face_image_info().property_mask, 3);
    let mut second = first;
    second[0] = 0;
    let invalid = BiometricTemplate::new(
        BiometricKind::Face,
        FaceRecord::standard_biometric_header(),
        BiometricEncoding::Iso19794,
        &second,
    )?;
    let dg = BiometricDataGroup::new(BiometricKind::Face, &[template, invalid], None)?;
    assert_eq!(
        validate_dg2(dg.raw()).err(),
        Some(FaceErrorReason::Identifier.into())
    );
    Ok(())
}
