// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::corpus::{TestResult, bytes, case};
use rmrtd_core::dg::biometric::{
    BiometricDataGroup, BiometricEncoding, BiometricKind, BiometricTemplate,
};
use rmrtd_core::dg::dg4::{Dg4View, validate_dg4};
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::errors::{DataGroupValidationError, ModernIrisErrorReason as R};
#[derive(Clone, Copy)]
enum Format {
    Iso19794,
    Modern,
}
fn group(records: &[(Format, u8, &[u8])]) -> Result<BiometricDataGroup, DataGroupValidationError> {
    let mut templates = Vec::new();
    for (format, subtype, raw) in records {
        let (code, encoding) = match format {
            Format::Iso19794 => (9, BiometricEncoding::Iso19794),
            Format::Modern => (0x2c, BiometricEncoding::Iso39794),
        };
        let header = [
            0x81, 1, 16, 0x82, 1, *subtype, 0x87, 2, 1, 1, 0x88, 2, 0, code,
        ];
        templates.push(BiometricTemplate::new(
            BiometricKind::Iris,
            &header,
            encoding,
            raw,
        )?);
    }
    BiometricDataGroup::new(BiometricKind::Iris, &templates, None)
}
#[test]
fn modern_and_legacy_templates_keep_exact_evidence_and_their_original_positions() -> TestResult {
    let modern = include_bytes!("../../../../vectors/iso39794_iris/full.der");
    let left = include_bytes!("../../../../vectors/iso39794_iris/left.der");
    let legacy = include_bytes!("../../../../vectors/iris_record/single_iir.bin");
    let raw = group(&[
        (Format::Modern, 1, modern),
        (Format::Iso19794, 1, legacy),
        (Format::Modern, 2, left),
    ])?;
    let owned = validate_dg4(raw.raw())?;
    let view = owned.view()?;
    assert_eq!(view.template_count(), 3);
    assert_eq!(view.records().len(), 1);
    assert_eq!(view.iso19794_template_indices(), [1]);
    assert_eq!(view.modern_records().len(), 2);
    for ((record, index), expected) in view
        .modern_records()
        .iter()
        .zip([0, 2])
        .zip([modern.as_slice(), left.as_slice()])
    {
        assert_eq!(record.template_index(), index);
        assert_eq!(record.record().raw(), expected);
        assert_eq!(record.record().images()?.len(), 1);
    }
    assert_eq!(view.records()[0].raw(), legacy);
    assert_eq!(owned.encode_lds()?.as_slice(), raw.raw());
    Ok(())
}
#[test]
fn dg4_requires_exact_eye_selectors_and_one_coherent_eye_per_template() -> TestResult {
    let modern = include_bytes!("../../../../vectors/iso39794_iris/minimal.der");
    for subtype in [0, 2] {
        assert_eq!(
            Dg4View::parse(group(&[(Format::Modern, subtype, modern)])?.raw()).err(),
            Some(R::Subtype.into())
        );
    }
    for id in ["data_eyes_1_2", "data_eyes_0_0"] {
        let raw = bytes(&case(id)?.input_hex)?;
        assert_eq!(
            Dg4View::parse(group(&[(Format::Modern, 0, &raw)])?.raw()).err(),
            Some(R::Dg4Eye.into())
        );
    }
    for (id, subtype) in [("data_eyes_1_1", 1), ("data_unknown_eye", 0)] {
        let raw = bytes(&case(id)?.input_hex)?;
        assert!(Dg4View::parse(group(&[(Format::Modern, subtype, &raw)])?.raw()).is_ok());
    }
    Ok(())
}
#[test]
fn a_valid_first_template_cannot_hide_invalid_modern_secondary_data() -> TestResult {
    let modern = include_bytes!("../../../../vectors/iso39794_iris/minimal.der");
    let raw = group(&[(Format::Modern, 1, modern), (Format::Modern, 1, &[0x66, 0])])?;
    let expected = R::Common(rmrtd_core::errors::CommonBiometricErrorReason::MissingField);
    assert_eq!(validate_dg4(raw.raw()).err(), Some(expected.into()));
    assert_eq!(
        DataGroupValidationError::from(expected).stable_code(),
        "DG_INVALID_MODERN_IRIS"
    );
    Ok(())
}
#[test]
fn unknown_format_evidence_and_empty_issuer_data_do_not_gain_an_image_validation_claim()
-> TestResult {
    let raw = bytes(&case("data_opaque_format")?.input_hex)?;
    let owned = group(&[(Format::Modern, 1, &raw)])?;
    let view = Dg4View::parse(owned.raw())?;
    assert_eq!(
        view.modern_records()[0].record().images()?[0].format(),
        None
    );
    let empty = BiometricDataGroup::new(
        BiometricKind::Iris,
        &[],
        Some(b"public synthetic issuer data"),
    )?;
    let empty = Dg4View::parse(empty.raw())?;
    assert_eq!(empty.template_count(), 0);
    assert!(empty.records().is_empty());
    assert!(empty.modern_records().is_empty());
    assert_eq!(
        empty.issuer_data(),
        Some(b"public synthetic issuer data".as_slice())
    );
    Ok(())
}
#[test]
fn dg4_compatibility_cloning_creates_independent_erasing_evidence() -> TestResult {
    fn clears<T: zeroize::ZeroizeOnDrop>() {}
    clears::<rmrtd_core::dg::dg4::Dg4Validation>();
    let raw = group(&[(
        Format::Modern,
        1,
        include_bytes!("../../../../vectors/iso39794_iris/full.der"),
    )])?;
    let first = validate_dg4(raw.raw())?;
    let other = first.clone();
    assert_ne!(first.raw().as_ptr(), other.raw().as_ptr());
    drop(first);
    assert_eq!(other.view()?.modern_records().len(), 1);
    assert_eq!(other.raw(), raw.raw());
    Ok(())
}
