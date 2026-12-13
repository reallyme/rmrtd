// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::corpus::{TestError, TestResult, bytes, load};
use rmrtd_core::dg::biometric::{
    BiometricDataGroup, BiometricEncoding, BiometricKind, BiometricTemplate,
};
use rmrtd_core::dg::dg4::{Dg4View, validate_dg4};
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::errors::{DataGroupValidationError, IrisErrorReason as R};
use rmrtd_core::models::image_inspection::ImageInspectionPolicy;
use rmrtd_core::models::iris_record::{IrisCoordinates, IrisRecordView};
pub fn envelope(
    raw: &[u8],
    side: u8,
    format: u8,
) -> Result<BiometricDataGroup, DataGroupValidationError> {
    let h = [
        0x81, 1, 16, 0x82, 1, side, 0x87, 2, 1, 1, 0x88, 2, 0, format,
    ];
    let template = BiometricTemplate::new(
        BiometricKind::Iris,
        &h,
        if format == 0x2c {
            BiometricEncoding::Iso39794
        } else {
            BiometricEncoding::Iso19794
        },
        raw,
    )?;
    BiometricDataGroup::new(BiometricKind::Iris, &[template], None)
}
#[test]
fn two_templates_empty_issuer_evidence_and_sod_bytes_are_preserved() -> TestResult {
    use sha2::{Digest, Sha256};
    let raw = include_bytes!("../../../../vectors/iris_record/two_eye_dg4.bin");
    let owned = validate_dg4(raw)?;
    assert_eq!(owned.view()?.records().len(), 2);
    assert_eq!(owned.encode_lds()?.as_slice(), raw);
    assert_eq!(Sha256::digest(owned.raw()), Sha256::digest(raw));
    let clone = owned.clone();
    assert_eq!(clone.raw(), raw);
    assert_ne!(clone.raw().as_ptr(), owned.raw().as_ptr());
    let empty = validate_dg4(include_bytes!(
        "../../../../vectors/iris_record/empty_dg4.bin"
    ))?;
    let view = empty.view()?;
    assert!(view.records().is_empty());
    assert_eq!(
        view.issuer_data(),
        Some(b"public synthetic issuer nonce".as_slice())
    );
    Ok(())
}
#[test]
fn dg4_eye_selectors_are_coherent_and_each_bit_has_one_eye() -> TestResult {
    let raw = include_bytes!("../../../../vectors/iris_record/single_iir.bin");
    Dg4View::parse(envelope(raw, 1, 9)?.raw())?;
    assert_eq!(
        Dg4View::parse(envelope(raw, 0, 9)?.raw()).err(),
        Some(R::Subtype.into())
    );
    assert_eq!(
        Dg4View::parse(envelope(raw, 2, 9)?.raw()).err(),
        Some(R::Subtype.into())
    );
    let row = load()?
        .cases
        .into_iter()
        .find(|v| v.id == "two_eyes")
        .ok_or(TestError::Fixture)?;
    let raw = bytes(&row.input_hex)?;
    assert_eq!(
        Dg4View::parse(envelope(&raw, 0, 9)?.raw()).err(),
        Some(R::Dg4Feature.into())
    );
    Ok(())
}
#[test]
fn polar_cbeff_context_is_explicit_and_modern_semantics_stay_separate() -> TestResult {
    let mut raw = include_bytes!("../../../../vectors/iris_record/single_iir.bin").to_vec();
    raw[17..19].copy_from_slice(&0x100u16.to_be_bytes());
    assert_eq!(
        IrisRecordView::parse(&raw, IrisCoordinates::Rectilinear).err(),
        Some(R::Properties)
    );
    let group = envelope(&raw, 1, 11)?;
    let view = Dg4View::parse(group.raw())?;
    assert_eq!(
        view.records()[0].header().coordinates(),
        IrisCoordinates::Polar
    );
    assert!(view.records()[0].header().boundaries_extracted());
    assert_eq!(
        Dg4View::parse(envelope(&[0x66, 0], 0, 0x2c)?.raw()).err(),
        Some(
            rmrtd_core::errors::ModernIrisErrorReason::Common(
                rmrtd_core::errors::CommonBiometricErrorReason::MissingField
            )
            .into()
        )
    );
    Ok(())
}
#[test]
fn jpeg_and_jpeg2000_inspection_checks_known_dimensions_and_components() -> TestResult {
    for id in ["encoding_6", "encoding_8", "encoding_14", "encoding_16"] {
        let row = load()?
            .cases
            .into_iter()
            .find(|v| v.id == id)
            .ok_or(TestError::Fixture)?;
        let mut raw = bytes(&row.input_hex)?;
        {
            let view = IrisRecordView::parse(&raw, IrisCoordinates::Rectilinear)?;
            let report = view.eyes()[0].images()[0]
                .inspect(view.header(), ImageInspectionPolicy::default())?;
            assert_eq!(report.width(), 2);
            assert_eq!(report.height(), 2);
        }
        raw[24] = 3;
        let view = IrisRecordView::parse(&raw, IrisCoordinates::Rectilinear)?;
        assert_eq!(
            view.eyes()[0].images()[0]
                .inspect(view.header(), ImageInspectionPolicy::default())
                .err(),
            Some(R::ImageHeaderMismatch)
        );
    }
    Ok(())
}
#[test]
fn raw_and_jpeg_ls_records_do_not_claim_native_inspection() -> TestResult {
    for id in ["encoding_2", "encoding_4", "encoding_10", "encoding_12"] {
        let row = load()?
            .cases
            .into_iter()
            .find(|v| v.id == id)
            .ok_or(TestError::Fixture)?;
        let raw = bytes(&row.input_hex)?;
        let view = IrisRecordView::parse(&raw, IrisCoordinates::Rectilinear)?;
        assert_eq!(
            view.eyes()[0].images()[0]
                .inspect(view.header(), ImageInspectionPolicy::default())
                .err(),
            Some(R::UnsupportedInspection)
        );
    }
    Ok(())
}
#[test]
fn every_dg4_prefix_and_unconsumed_suffix_is_rejected() -> TestResult {
    let raw = include_bytes!("../../../../vectors/iris_record/two_eye_dg4.bin");
    for n in 0..raw.len() {
        assert!(Dg4View::parse(&raw[..n]).is_err());
    }
    let mut raw = raw.to_vec();
    raw.push(0);
    assert!(Dg4View::parse(&raw).is_err());
    Ok(())
}
#[cfg(feature = "host-crypto")]
#[test]
fn dispatcher_selects_dg4_semantics_and_typed_failures() -> TestResult {
    use rmrtd_core::{DataGroupValidationResult, parse_data_group};
    let raw = include_bytes!("../../../../vectors/iris_record/two_eye_dg4.bin");
    assert!(matches!(
        parse_data_group(raw)?.result,
        DataGroupValidationResult::Dg4(_)
    ));
    assert!(parse_data_group(&[0x76, 0]).is_err());
    let mut raw = include_bytes!("../../../../vectors/iris_record/single_iir.bin").to_vec();
    raw[4] = b'9';
    let error = parse_data_group(envelope(&raw, 1, 9)?.raw())
        .err()
        .ok_or(TestError::Fixture)?;
    assert_eq!(error, DataGroupValidationError::Iris(R::Version));
    assert_eq!(error.stable_code(), "DG_INVALID_IRIS_RECORD");
    Ok(())
}

#[test]
fn missing_eye_header_is_distinct_from_explicit_unspecified() -> TestResult {
    use rmrtd_core::errors::BiometricErrorReason;
    let raw = include_bytes!("../../../../vectors/iris_record/single_iir.bin");
    let missing = [0x81, 1, 16, 0x87, 2, 1, 1, 0x88, 2, 0, 9];
    assert_eq!(
        BiometricTemplate::new(
            BiometricKind::Iris,
            &missing,
            BiometricEncoding::Iso19794,
            raw
        )
        .err(),
        Some(DataGroupValidationError::Biometric(
            BiometricErrorReason::MissingHeaderField
        ))
    );
    let mut unknown = raw.to_vec();
    unknown[45] = 0;
    Dg4View::parse(envelope(&unknown, 0, 9)?.raw())?;
    assert_eq!(
        Dg4View::parse(envelope(&unknown, 1, 9)?.raw()).err(),
        Some(R::Subtype.into())
    );
    Ok(())
}
#[test]
fn marker_identification_cannot_establish_compressed_image_validity() -> TestResult {
    let raw = include_bytes!("../../../../vectors/iris_record/single_iir.bin");
    let view = IrisRecordView::parse(raw, IrisCoordinates::Rectilinear)?;
    assert!(matches!(
        view.eyes()[0].images()[0].inspect(view.header(), ImageInspectionPolicy::default()),
        Err(R::Inspection(_))
    ));
    let row = load()?
        .cases
        .into_iter()
        .find(|r| r.id == "encoding_6")
        .ok_or(TestError::Fixture)?;
    let mut raw = bytes(&row.input_hex)?;
    raw[22] = 8;
    let view = IrisRecordView::parse(&raw, IrisCoordinates::Rectilinear)?;
    assert_eq!(
        view.eyes()[0].images()[0]
            .inspect(view.header(), ImageInspectionPolicy::default())
            .err(),
        Some(R::ImageHeaderMismatch)
    );
    Ok(())
}
