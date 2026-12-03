// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::corpus::{TestError, TestResult, bytes, case, fields, kind, load};
use rmrtd_core::dg::biometric::{BiometricSubtype, FingerPosition, Side};
use rmrtd_core::errors::ModernFingerErrorReason as R;
use rmrtd_core::models::image_inspection::ImageInspectionPolicy;
use rmrtd_core::models::iso39794_common::{ChoiceEncoding, CommonData, ScoreOrError};
use rmrtd_core::models::iso39794_finger::{
    FingerBlock, FingerBlockKind as K, FingerBlockView, FingerCodeDomain as D, FingerCodeSelection,
    FingerFieldName as N, FingerSamplingUnits, FingerValue, ModernFingerImageFormat,
};
fn owned(id: &str) -> Result<FingerBlock, TestError> {
    let row = case(id)?;
    Ok(FingerBlock::parse(
        kind(&row.kind)?,
        &bytes(&row.input_hex)?,
    )?)
}
#[test]
fn typed_enum_constructors_preserve_direct_fallback_amendment_and_opaque_fields() -> TestResult {
    for row in load()?
        .cases
        .into_iter()
        .filter(|r| r.kind.starts_with("enum_") && r.reason == "accept")
    {
        let raw = bytes(&row.input_hex)?;
        let k = kind(&row.kind)?;
        let K::Enumeration(domain) = k else {
            return Err(TestError::Fixture);
        };
        let view = FingerBlockView::parse(k, &raw)?;
        let value = view.root().code(N::Value).ok_or(TestError::Fixture)?;
        let constructed = match value.selection() {
            FingerCodeSelection::Direct => FingerBlock::new_enumeration(
                domain,
                value.numeric_code().ok_or(TestError::Fixture)?,
                ChoiceEncoding::Direct,
                &[],
            )?,
            FingerCodeSelection::Fallback => {
                let fs = fields(&raw)?;
                FingerBlock::new_enumeration(
                    domain,
                    value.numeric_code().ok_or(TestError::Fixture)?,
                    ChoiceEncoding::Extension,
                    fs.get(1..).ok_or(TestError::Fixture)?,
                )?
            }
            FingerCodeSelection::OpaqueExtension => {
                FingerBlock::new_format_extension(&fields(&raw)?)?
            }
        };
        assert_eq!(constructed.raw(), raw, "{}", row.id);
    }
    Ok(())
}
#[test]
fn amendment_codes_remain_separate_from_the_iso_fallback() -> TestResult {
    for (id, domain, base, amended) in [
        ("amended_position_23", D::Position, 2, 23),
        ("amended_impression_41", D::Impression, 0, 41),
    ] {
        let o = owned(id)?;
        let v = o.view()?;
        let code = v.root().code(N::Value).ok_or(TestError::Fixture)?;
        assert_eq!(code.domain(), domain);
        assert_eq!(code.numeric_code(), Some(base));
        assert_eq!(code.ansi_nist_code(), Some(amended));
        assert_eq!(code.selection(), FingerCodeSelection::Fallback);
        assert!(code.extensions().is_empty());
    }
    let o = owned("enum_position_extension")?;
    let v = o.view()?;
    assert_eq!(
        v.root()
            .code(N::Value)
            .ok_or(TestError::Fixture)?
            .extensions()
            .len(),
        1
    );
    Ok(())
}
#[test]
fn image_format_extensions_have_no_invented_fallback() -> TestResult {
    let o = owned("format_empty_extension")?;
    let v = o.view()?;
    let code = v.root().code(N::Value).ok_or(TestError::Fixture)?;
    assert_eq!(code.numeric_code(), None);
    assert_eq!(code.selection(), FingerCodeSelection::OpaqueExtension);
    assert_eq!(
        FingerBlock::new_enumeration(D::ImageFormat, 2, ChoiceEncoding::Extension, &[]).err(),
        Some(rmrtd_core::errors::CommonBiometricErrorReason::Choice.into())
    );
    let o = owned("representation_opaque_format")?;
    let v = o.view()?;
    let images = v.images()?;
    assert_eq!(images[0].format(), None);
    assert_eq!(images[0].known_mime(), None);
    assert_eq!(
        images[0].inspect(ImageInspectionPolicy::default()).err(),
        Some(R::UnsupportedInspection)
    );
    Ok(())
}
#[test]
fn independent_boolean_presence_and_optional_zero_rotation_are_retained() -> TestResult {
    let absent = owned("representation_0")?;
    let absent = absent.view()?;
    let full = owned("representation_1")?;
    let full = full.view()?;
    for name in [
        N::PositionComputed,
        N::RotatedToVertical,
        N::LossilyCompressed,
    ] {
        assert_eq!(absent.root().boolean(name), None);
        assert_eq!(full.root().boolean(name), Some(false));
    }
    assert_eq!(absent.root().unsigned(N::Rotation), None);
    assert_eq!(full.root().unsigned(N::Rotation), Some(0));
    for (id, name) in [
        ("boolean_8_255", N::PositionComputed),
        ("boolean_10_255", N::RotatedToVertical),
        ("boolean_11_255", N::LossilyCompressed),
    ] {
        let o = owned(id)?;
        assert_eq!(o.view()?.root().boolean(name), Some(true));
    }
    Ok(())
}
#[test]
fn sampling_retains_zero_and_domain_qualified_units_without_invented_density() -> TestResult {
    for (id, units) in [
        ("units_0", FingerSamplingUnits::Inch),
        ("units_1", FingerSamplingUnits::Centimetre),
    ] {
        let o = owned(id)?;
        let v = o.view()?;
        assert_eq!(v.root().unsigned(N::SamplesPerUnit), Some(0));
        assert!(
            matches!(v.root().field(N::UnitDimension).map(|v|v.value()),Some(FingerValue::Units(u))if*u==units)
        );
    }
    Ok(())
}
#[test]
fn confidence_absence_zero_and_reported_error_are_distinct_untrusted_claims() -> TestResult {
    let absent = owned("segment_0")?;
    assert!(absent.view()?.root().field(N::Confidence).is_none());
    let zero = owned("confidence_0")?;
    let v = zero.view()?;
    assert!(matches!(
        v.root().field(N::Confidence).map(|v| v.value()),
        Some(FingerValue::Confidence(ScoreOrError::Score(0)))
    ));
    for id in ["confidence_error_0", "confidence_error_1"] {
        let o = owned(id)?;
        let v = o.view()?;
        assert!(matches!(
            v.root().field(N::Confidence).map(|v| v.value()),
            Some(FingerValue::Confidence(ScoreOrError::Error(_)))
        ));
    }
    Ok(())
}
#[test]
fn visible_comments_keep_absent_empty_list_empty_value_and_opaque_text_distinct() -> TestResult {
    let o = owned("representation_0")?;
    assert!(o.view()?.root().field(N::Comments).is_none());
    for (id, count, len) in [
        ("comment_empty_list", 0, None),
        ("comment_empty_value", 1, Some(0)),
        ("representation_1", 1, Some(21)),
    ] {
        let o = owned(id)?;
        let v = o.view()?;
        let Some(FingerValue::Comments(values)) = v.root().field(N::Comments).map(|v| v.value())
        else {
            return Err(TestError::Fixture);
        };
        assert_eq!(values.len(), count);
        assert_eq!(values.first().map(|v| v.len()), len);
    }
    Ok(())
}
#[test]
fn capture_quality_pad_and_vendor_metadata_reuse_the_complete_common_models() -> TestResult {
    let o = owned("representation_1")?;
    let v = o.view()?;
    for name in [N::CaptureDate, N::Quality, N::Pad, N::VendorData] {
        assert!(matches!(
            v.root().field(name).map(|v| v.value()),
            Some(FingerValue::Common(_))
        ));
    }
    assert!(
        matches!(v.root().field(N::Pad).map(|v|v.value()),Some(FingerValue::Common(CommonData::PadData(p)))if p.decision().is_some()&&p.challenges().is_some())
    );
    let c = v.root().child(N::CaptureDevice).ok_or(TestError::Fixture)?;
    assert!(c.field(N::Model).is_some());
    assert!(c.field(N::Certifications).is_some());
    let segmentation = &v
        .root()
        .children(N::Segmentations)
        .ok_or(TestError::Fixture)?[0];
    let segment = &segmentation
        .children(N::Segments)
        .ok_or(TestError::Fixture)?[0];
    assert_eq!(
        segment
            .children(N::Coordinates)
            .ok_or(TestError::Fixture)?
            .len(),
        2
    );
    assert!(segment.field(N::Confidence).is_some());
    Ok(())
}
#[test]
fn iso_positions_have_correct_side_and_digit_selectors_without_legacy_reinterpretation()
-> TestResult {
    for (position, side, digit) in [
        (2, Side::Right, FingerPosition::Index),
        (7, Side::Left, FingerPosition::Index),
        (22, Side::Right, FingerPosition::Unspecified),
        (30, Side::Left, FingerPosition::Unspecified),
        (46, Side::Unspecified, FingerPosition::Index),
        (999, Side::Unspecified, FingerPosition::Unspecified),
    ] {
        let o = FingerBlock::new_enumeration(D::Position, position, ChoiceEncoding::Direct, &[])?;
        let v = o.view()?;
        assert_eq!(
            v.root()
                .code(N::Value)
                .ok_or(TestError::Fixture)?
                .cbeff_subtype()?,
            BiometricSubtype::Finger {
                side,
                position: digit
            }
        );
    }
    let o = owned("multi_finger")?;
    let v = o.view()?;
    assert_eq!(v.images()?.len(), 2);
    assert_eq!(
        v.reported_subtype()?,
        BiometricSubtype::Finger {
            side: Side::Unspecified,
            position: FingerPosition::Index
        }
    );
    assert_eq!(v.images()?[0].position().numeric_code(), Some(2));
    assert_eq!(v.images()?[1].position().numeric_code(), Some(7));
    Ok(())
}
#[test]
fn every_assigned_format_identifies_but_only_the_explicit_supported_header_profile_inspects()
-> TestResult {
    for (id, format, mime) in [
        (
            "format_image_5032_0",
            ModernFingerImageFormat::Pgm,
            "image/x-portable-graymap",
        ),
        (
            "format_image_5035_0",
            ModernFingerImageFormat::Pgm,
            "image/x-portable-graymap",
        ),
        (
            "format_image_ffa0_1",
            ModernFingerImageFormat::Wsq,
            "image/x-wsq",
        ),
        (
            "format_image_ff4fff51_2",
            ModernFingerImageFormat::Jpeg2000Lossy,
            "image/jp2",
        ),
        (
            "format_image_ff4fff51_3",
            ModernFingerImageFormat::Jpeg2000Lossless,
            "image/jp2",
        ),
        (
            "format_image_89504e470d0a1a0a_4",
            ModernFingerImageFormat::Png,
            "image/png",
        ),
    ] {
        let o = owned(id)?;
        let v = o.view()?;
        let images = v.images()?;
        assert_eq!(images[0].format(), Some(format));
        assert_eq!(images[0].known_mime(), Some(mime));
        if !matches!(
            format,
            ModernFingerImageFormat::Jpeg2000Lossy | ModernFingerImageFormat::Jpeg2000Lossless
        ) {
            assert_eq!(
                images[0].inspect(ImageInspectionPolicy::default()).err(),
                Some(R::UnsupportedInspection)
            );
        }
    }
    for id in ["representation_0", "format_image_jp2"] {
        let o = owned(id)?;
        let v = o.view()?;
        let report = v.images()?[0].inspect(ImageInspectionPolicy::default())?;
        assert_eq!(
            (report.width(), report.height(), report.components()),
            (2, 2, 1)
        );
    }
    let rgb = owned("format_image_rgb")?;
    assert_eq!(
        rgb.view()?.images()?[0]
            .inspect(ImageInspectionPolicy::default())
            .err(),
        Some(R::ImageHeaderMismatch)
    );
    Ok(())
}
#[test]
fn coordinate_bounds_require_actual_inspection_rather_than_invented_record_dimensions() -> TestResult
{
    let o = owned("inspection_coordinates_outside")?;
    let v = o.view()?;
    assert_eq!(
        v.images()?[0]
            .inspect(ImageInspectionPolicy::default())
            .err(),
        Some(R::CoordinateBounds)
    );
    Ok(())
}
#[test]
fn aggregate_subtype_retains_only_equal_selectors_not_shared_digit_bits() -> TestResult {
    for (id, side, position) in [
        (
            "common_subtype_2_3",
            Side::Right,
            FingerPosition::Unspecified,
        ),
        (
            "common_subtype_1_6",
            Side::Unspecified,
            FingerPosition::Thumb,
        ),
        (
            "common_subtype_0_2",
            Side::Unspecified,
            FingerPosition::Unspecified,
        ),
    ] {
        let o = owned(id)?;
        assert_eq!(
            o.view()?.reported_subtype()?,
            BiometricSubtype::Finger { side, position }
        );
    }
    Ok(())
}

#[test]
fn optional_confidence_distinguishes_absence_zero_and_reported_error_after_construction()
-> TestResult {
    use rmrtd_core::models::iso39794_common::CommonCode;
    for id in [
        "segment_0",
        "confidence_0",
        "confidence_error_0",
        "confidence_error_1",
    ] {
        let row = case(id)?;
        let raw = bytes(&row.input_hex)?;
        let owner = FingerBlock::new(K::Segment, &fields(&raw)?)?;
        assert_eq!(owner.raw(), raw);
        let view = owner.view()?;
        match view.root().field(N::Confidence).map(|v| v.value()) {
            None => assert_eq!(id, "segment_0"),
            Some(FingerValue::Confidence(ScoreOrError::Score(score))) => {
                assert_eq!(id, "confidence_0");
                assert_eq!(*score, 0);
            }
            Some(FingerValue::Confidence(ScoreOrError::Error(error))) => {
                assert!(id.starts_with("confidence_error_"));
                assert_eq!(error.reported_code(), Some(CommonCode::FailureToAssess));
            }
            _ => return Err(TestError::Fixture),
        }
    }
    Ok(())
}
