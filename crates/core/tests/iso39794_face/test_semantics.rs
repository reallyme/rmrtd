// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::corpus::{TestError, TestResult, bytes, case, kind, profile};
use rmrtd_core::models::iso39794_face::{
    FaceBlock, FaceBlockKind as K, FaceBlockView, FaceEnumDomain as D, FaceEnumEncoding,
    FaceEnumSelection, FaceFieldName as N, FaceProfile, FaceValue, ModernFaceImageFormat,
};
#[test]
fn complete_primary_metadata_has_a_real_image_and_optional_zeroes() -> TestResult {
    let raw = include_bytes!("../../../../vectors/iso39794_face/primary.der");
    let view = FaceBlockView::parse(K::Data, raw, FaceProfile::EmrtdPrimary)?;
    let images = view.images()?;
    assert_eq!(images.len(), 1);
    assert_eq!(images[0].format(), Some(ModernFaceImageFormat::Jpeg));
    assert_eq!(images[0].dimensions()?, Some((2, 2)));
    let reps = view
        .root()
        .children(N::Representations)
        .ok_or(TestError::Fixture)?;
    let identity = reps[0].child(N::Identity).ok_or(TestError::Fixture)?;
    assert_eq!(
        identity
            .enumeration(N::Gender)
            .and_then(|c| c.numeric_code()),
        Some(2)
    );
    assert_eq!(
        identity
            .child(N::Properties)
            .and_then(|v| v.boolean(N::Glasses)),
        Some(false)
    );
    let angle = identity
        .child(N::Pose)
        .and_then(|p| p.child(N::Yaw))
        .ok_or(TestError::Fixture)?;
    assert!(
        matches!(angle.field(N::AngleValue).map(|v|v.value()),Some(FaceValue::Angle(n))if **n==-15)
    );
    assert_eq!(
        angle
            .unsigned(N::AngleUncertainty)
            .ok_or(TestError::Fixture)?
            .to_u64()?,
        0
    );
    Ok(())
}
#[test]
fn optional_flags_and_attributes_never_invent_false_or_zero() -> TestResult {
    for (id, name) in [
        ("properties_iso_0", N::Glasses),
        ("expression_iso_0", N::Neutral),
        ("spectral_iso_0", N::Thermal),
        ("processing_iso_0", N::Normalised),
    ] {
        let row = case(id)?;
        let raw = bytes(&row.input_hex)?;
        let view = FaceBlockView::parse(kind(&row.kind)?, &raw, profile(&row.profile)?)?;
        assert_eq!(view.root().boolean(name), None);
    }
    let raw = bytes(&case("identity_iso_0")?.input_hex)?;
    let view = FaceBlockView::parse(K::Identity, &raw, FaceProfile::Iso)?;
    assert!(view.root().unsigned(N::SubjectHeight).is_none());
    assert!(view.root().enumeration(N::Gender).is_none());
    Ok(())
}
#[test]
fn all_coordinate_and_anthropometric_alternatives_remain_distinct() -> TestResult {
    for family in ["landmark_coordinates", "anthropometric"] {
        let mut alternatives = Vec::new();
        for branch in 0..3 {
            let id = format!("{family}_{branch}_emrtd");
            let row = case(&id)?;
            let raw = bytes(&row.input_hex)?;
            let v = FaceBlockView::parse(kind(&row.kind)?, &raw, profile(&row.profile)?)?;
            alternatives.push(v.root().alternative());
        }
        assert_ne!(alternatives[0], alternatives[1]);
        assert_ne!(alternatives[1], alternatives[2]);
        assert_ne!(alternatives[0], alternatives[2]);
    }
    Ok(())
}
#[test]
fn unbounded_schema_integers_are_preserved_without_machine_truncation() -> TestResult {
    let raw = bytes(&case("texture_wide_128")?.input_hex)?;
    let v = FaceBlockView::parse(K::Texture, &raw, FaceProfile::Iso)?;
    let n = v.root().unsigned(N::UInPixel).ok_or(TestError::Fixture)?;
    assert_eq!(n.magnitude().len(), 16);
    assert!(n.to_u64().is_err());
    Ok(())
}
#[test]
fn image_format_extensions_have_no_invented_fallback() -> TestResult {
    let raw = bytes(&case("enum_format_extension")?.input_hex)?;
    let v = FaceBlockView::parse(K::Enumeration(D::ImageFormat), &raw, FaceProfile::Iso)?;
    let value = v
        .root()
        .enumeration(N::ChoiceValue)
        .ok_or(TestError::Fixture)?;
    assert_eq!(value.selection(), FaceEnumSelection::OpaqueExtension);
    assert_eq!(value.numeric_code(), None);
    assert_eq!(value.extensions().len(), 1);
    Ok(())
}
#[test]
fn independent_image_inspection_matches_only_supported_headers() -> TestResult {
    let view = FaceBlockView::parse(
        K::Data,
        include_bytes!("../../../../vectors/iso39794_face/primary.der"),
        FaceProfile::EmrtdPrimary,
    )?;
    let images = view.images()?;
    let report = images[0].inspect(Default::default())?;
    assert_eq!(
        (report.width(), report.height(), report.components()),
        (2, 2, 3)
    );
    Ok(())
}
#[test]
fn typed_enum_and_nested_choice_construction_match_independent_bytes() -> TestResult {
    let coord = FaceBlock::parse(
        K::Coordinates2D,
        &bytes(&case("coordinate_2d_emrtd_0")?.input_hex)?,
        FaceProfile::EmrtdPrimary,
    )?;
    let c = FaceBlock::new_choice(K::LandmarkCoordinates, &coord, FaceProfile::EmrtdPrimary)?;
    assert_eq!(
        c.raw(),
        bytes(&case("landmark_coordinates_0_emrtd")?.input_hex)?
    );
    let mpeg = FaceBlock::new_enumeration(
        D::Mpeg,
        0,
        FaceEnumEncoding::Fallback,
        &[],
        FaceProfile::EmrtdPrimary,
    )?;
    let mpeg = FaceBlock::new_choice(K::LandmarkKind, &mpeg, FaceProfile::EmrtdPrimary)?;
    assert_eq!(mpeg.raw(), [0xa0, 7, 0xa0, 5, 0xa1, 3, 0x80, 1, 0]);
    Ok(())
}

#[test]
fn unavailable_angle_uncertainty_differs_from_explicit_zero() -> TestResult {
    for (id, expected) in [("angle_iso_0", None), ("angle_uncertainty_0", Some(0))] {
        let raw = bytes(&case(id)?.input_hex)?;
        let v = FaceBlockView::parse(K::Angle, &raw, FaceProfile::Iso)?;
        assert_eq!(
            v.root()
                .unsigned(N::AngleUncertainty)
                .map(|n| n.to_u64())
                .transpose()?,
            expected
        );
    }
    Ok(())
}
#[test]
fn anthropometric_kind_choices_keep_their_nested_code_vocabulary() -> TestResult {
    for branch in 0..3 {
        let row = case(&format!("kind_anthropometric_{branch}_emrtd"))?;
        let raw = bytes(&row.input_hex)?;
        let v = FaceBlockView::parse(K::LandmarkKind, &raw, FaceProfile::EmrtdPrimary)?;
        let inner = v
            .root()
            .child(N::Anthropometric)
            .ok_or(TestError::Fixture)?;
        let field = [
            N::AnthropometricName,
            N::AnthropometricPointName,
            N::AnthropometricPointId,
        ][branch];
        assert_eq!(
            inner.enumeration(field).and_then(|v| v.numeric_code()),
            Some(0)
        );
    }
    Ok(())
}
#[test]
fn image_header_mismatch_requires_explicit_inspection() -> TestResult {
    let raw = bytes(&case("image_header_size_mismatch")?.input_hex)?;
    let v = FaceBlockView::parse(K::Representation, &raw, FaceProfile::Iso)?;
    let images = v.images()?;
    assert_eq!(
        images[0].inspect(Default::default()).err(),
        Some(rmrtd_core::errors::ModernFaceErrorReason::ImageHeaderMismatch)
    );
    Ok(())
}
#[test]
fn supported_png_metadata_does_not_claim_an_available_image_inspector() -> TestResult {
    let raw = bytes(&case("png_additional")?.input_hex)?;
    let v = FaceBlockView::parse(K::Representation, &raw, FaceProfile::EmrtdAdditional)?;
    let images = v.images()?;
    assert_eq!(images[0].format(), Some(ModernFaceImageFormat::Png));
    assert_eq!(
        images[0].inspect(Default::default()).err(),
        Some(rmrtd_core::errors::ModernFaceErrorReason::UnsupportedImageFormat)
    );
    Ok(())
}

#[test]
fn portable_maps_identify_both_plain_and_binary_forms() -> TestResult {
    for magic in ["P2", "P3", "P5", "P6"] {
        let row = case(&format!("netpbm_{magic}").to_ascii_lowercase())?;
        let raw = bytes(&row.input_hex)?;
        let v = FaceBlockView::parse(K::Representation, &raw, FaceProfile::Iso)?;
        let images = v.images()?;
        assert_eq!(
            images[0].format(),
            Some(if matches!(magic, "P2" | "P5") {
                ModernFaceImageFormat::Pgm
            } else {
                ModernFaceImageFormat::Ppm
            })
        );
        assert_eq!(
            images[0].inspect(Default::default()).err(),
            Some(rmrtd_core::errors::ModernFaceErrorReason::UnsupportedImageFormat)
        );
    }
    Ok(())
}
