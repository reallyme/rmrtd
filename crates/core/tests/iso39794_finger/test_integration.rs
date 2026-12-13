// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::corpus::{TestResult, bytes, case};
use rmrtd_core::dg::biometric::{
    BiometricDataGroup, BiometricEncoding, BiometricKind, BiometricTemplate,
};
use rmrtd_core::dg::dg3::{Dg3View, validate_dg3};
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::errors::{DataGroupValidationError, ModernFingerErrorReason as R};
#[derive(Clone, Copy)]
enum Format {
    Iso19794,
    Modern,
}
fn group(records: &[(Format, u8, &[u8])]) -> Result<BiometricDataGroup, DataGroupValidationError> {
    let mut templates = Vec::new();
    for (format, subtype, raw) in records {
        let (code, encoding) = match format {
            Format::Iso19794 => (7, BiometricEncoding::Iso19794),
            Format::Modern => (0x28, BiometricEncoding::Iso39794),
        };
        let header = [
            0x81, 1, 8, 0x82, 1, *subtype, 0x87, 2, 1, 1, 0x88, 2, 0, code,
        ];
        templates.push(BiometricTemplate::new(
            BiometricKind::Finger,
            &header,
            encoding,
            raw,
        )?);
    }
    BiometricDataGroup::new(BiometricKind::Finger, &templates, None)
}
#[test]
fn modern_and_legacy_templates_keep_exact_evidence_and_their_original_positions() -> TestResult {
    let modern = include_bytes!("../../../../vectors/iso39794_finger/full.der");
    let left = include_bytes!("../../../../vectors/iso39794_finger/left.der");
    let legacy = include_bytes!("../../../../vectors/finger_record/single_fir.bin");
    let raw = group(&[
        (Format::Modern, 9, modern),
        (Format::Iso19794, 9, legacy),
        (Format::Modern, 10, left),
    ])?;
    let owned = validate_dg3(raw.raw())?;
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
fn modern_bht_selectors_must_agree_without_inventing_missing_position_information() -> TestResult {
    let modern = include_bytes!("../../../../vectors/iso39794_finger/minimal.der");
    for subtype in [0, 1, 8, 9] {
        assert!(Dg3View::parse(group(&[(Format::Modern, subtype, modern)])?.raw()).is_ok());
    }
    for subtype in [2, 5, 10, 13, 22] {
        assert_eq!(
            Dg3View::parse(group(&[(Format::Modern, subtype, modern)])?.raw()).err(),
            Some(R::Subtype.into())
        );
    }
    Ok(())
}
#[test]
fn dg3_rejects_multi_image_and_compound_features_while_standalone_records_remain_supported()
-> TestResult {
    let multiple = include_bytes!("../../../../vectors/iso39794_finger/multi.der");
    assert_eq!(
        Dg3View::parse(group(&[(Format::Modern, 8, multiple)])?.raw()).err(),
        Some(R::Dg3Image.into())
    );
    let compound = bytes(&case("data_compound")?.input_hex)?;
    assert_eq!(
        Dg3View::parse(group(&[(Format::Modern, 1, &compound)])?.raw()).err(),
        Some(R::Dg3Image.into())
    );
    Ok(())
}
#[test]
fn a_valid_first_template_cannot_hide_invalid_modern_secondary_data() -> TestResult {
    let modern = include_bytes!("../../../../vectors/iso39794_finger/minimal.der");
    let raw = group(&[(Format::Modern, 9, modern), (Format::Modern, 9, &[0x64, 0])])?;
    let expected = R::Common(rmrtd_core::errors::CommonBiometricErrorReason::MissingField);
    assert_eq!(validate_dg3(raw.raw()).err(), Some(expected.into()));
    assert_eq!(
        DataGroupValidationError::from(expected).stable_code(),
        "DG_INVALID_MODERN_FINGER"
    );
    Ok(())
}
#[test]
fn unknown_format_evidence_and_empty_issuer_data_do_not_gain_an_image_validation_claim()
-> TestResult {
    let raw = bytes(&case("data_opaque_format")?.input_hex)?;
    let owned = group(&[(Format::Modern, 9, &raw)])?;
    let view = Dg3View::parse(owned.raw())?;
    assert_eq!(
        view.modern_records()[0].record().images()?[0].format(),
        None
    );
    let empty = BiometricDataGroup::new(
        BiometricKind::Finger,
        &[],
        Some(b"public synthetic issuer data"),
    )?;
    let empty = Dg3View::parse(empty.raw())?;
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
fn dg3_compatibility_cloning_creates_independent_erasing_evidence() -> TestResult {
    fn clears<T: zeroize::ZeroizeOnDrop>() {}
    clears::<rmrtd_core::dg::dg3::Dg3Validation>();
    let raw = group(&[(
        Format::Modern,
        9,
        include_bytes!("../../../../vectors/iso39794_finger/full.der"),
    )])?;
    let first = validate_dg3(raw.raw())?;
    let other = first.clone();
    assert_ne!(first.raw().as_ptr(), other.raw().as_ptr());
    drop(first);
    assert_eq!(other.view()?.modern_records().len(), 1);
    assert_eq!(other.raw(), raw.raw());
    Ok(())
}
#[test]
fn a_known_palm_extension_cannot_pass_as_an_unspecified_or_individual_finger() -> TestResult {
    use super::corpus::fields;
    use rmrtd_core::dg::encoding::encode_lds_envelope;
    use rmrtd_core::models::iso39794_finger::{
        FingerBlock, FingerBlockKind as K, FingerFieldName as N,
    };
    for fallback in [0u8, 2] {
        let position = [0xa1, 6, 0x80, 1, fallback, 0x81, 1, 23];
        let o = FingerBlock::parse(
            K::Enumeration(rmrtd_core::models::iso39794_finger::FingerCodeDomain::Position),
            &position,
        )?;
        assert!(
            !o.view()?
                .root()
                .code(N::Value)
                .ok_or(super::corpus::TestError::Fixture)?
                .is_individual_finger()
        );
        let rep_raw = bytes(&case("representation_0")?.input_hex)?;
        let mut fs = fields(&rep_raw)?;
        let field = encode_lds_envelope(0xa0, &position)?;
        fs[0] = field.as_slice();
        let representation = FingerBlock::new(K::Representation, &fs)?;
        let list = encode_lds_envelope(0xa1, representation.raw())?;
        let data_raw = include_bytes!("../../../../vectors/iso39794_finger/minimal.der");
        let mut fs = fields(data_raw)?;
        fs[1] = list.as_slice();
        let data = FingerBlock::new(K::Data, &fs)?;
        assert_eq!(
            Dg3View::parse(group(&[(Format::Modern, 0, data.raw())])?.raw()).err(),
            Some(R::Dg3Image.into())
        );
    }
    Ok(())
}
