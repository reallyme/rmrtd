// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::corpus::{TestError, TestResult, bytes, case, fields, kind, load};
use rmrtd_core::errors::ModernIrisErrorReason as R;
use rmrtd_core::models::image_inspection::ImageInspectionPolicy;
use rmrtd_core::models::iso39794_common::{ChoiceEncoding, CommonData};
use rmrtd_core::models::iso39794_iris::{
    IrisBlock, IrisBlockKind as K, IrisBlockView, IrisCodeDomain as D, IrisCodeSelection,
    IrisFieldName as N, IrisRangingError, IrisValue, ModernIrisImageFormat as F,
};
fn owned(id: &str) -> Result<IrisBlock, TestError> {
    let row = case(id)?;
    Ok(IrisBlock::parse(kind(&row.kind)?, &bytes(&row.input_hex)?)?)
}
#[test]
fn typed_enumerations_preserve_primitive_direct_fallback_and_opaque_alternatives() -> TestResult {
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
        let view = IrisBlockView::parse(k, &raw)?;
        let value = view.root().code(N::Value).ok_or(TestError::Fixture)?;
        let constructed = match value.selection() {
            IrisCodeSelection::Primitive | IrisCodeSelection::Direct => IrisBlock::new_enumeration(
                domain,
                value.numeric_code().ok_or(TestError::Fixture)?,
                ChoiceEncoding::Direct,
                &[],
            )?,
            IrisCodeSelection::Fallback => {
                let fs = fields(&raw)?;
                IrisBlock::new_enumeration(
                    domain,
                    value.numeric_code().ok_or(TestError::Fixture)?,
                    ChoiceEncoding::Extension,
                    fs.get(1..).ok_or(TestError::Fixture)?,
                )?
            }
            IrisCodeSelection::OpaqueExtension => IrisBlock::new_format_extension(&fields(&raw)?)?,
        };
        assert_eq!(constructed.raw(), raw, "{}", row.id);
    }
    assert_eq!(
        IrisBlock::new_enumeration(D::ImageFormat, 3, ChoiceEncoding::Extension, &[]).err(),
        Some(rmrtd_core::errors::CommonBiometricErrorReason::Choice.into())
    );
    assert_eq!(
        IrisBlock::new_enumeration(D::EyeLabel, 1, ChoiceEncoding::Extension, &[]).err(),
        Some(rmrtd_core::errors::CommonBiometricErrorReason::Choice.into())
    );
    Ok(())
}
#[test]
fn absence_zero_and_range_failures_remain_distinct() -> TestResult {
    let absent = owned("representation_0")?;
    assert!(absent.view()?.root().range(N::Range).is_none());
    let roll = owned("roll_0")?;
    assert_eq!(roll.view()?.root().unsigned(N::Angle), Some(0));
    assert_eq!(roll.view()?.root().unsigned(N::Uncertainty), None);
    let roll = owned("roll_1")?;
    assert_eq!(roll.view()?.root().unsigned(N::Uncertainty), Some(0));
    for error in [
        IrisRangingError::Unassigned,
        IrisRangingError::Failed,
        IrisRangingError::Overflow,
    ] {
        let o = IrisBlock::new_range_error(error)?;
        let v = o.view()?;
        let value = v.root().range(N::Value).ok_or(TestError::Fixture)?;
        assert_eq!(value.distance_mm(), None);
        assert_eq!(value.reported_error(), Some(error));
    }
    for distance in [2, 300, 65533] {
        let o = IrisBlock::new_range_millimetres(distance)?;
        let v = o.view()?;
        let value = v.root().range(N::Value).ok_or(TestError::Fixture)?;
        assert_eq!(value.distance_mm(), Some(distance));
        assert_eq!(value.reported_error(), None);
    }
    for distance in [0, 1, 65534, 65535] {
        assert_eq!(
            IrisBlock::new_range_millimetres(distance).err(),
            Some(R::Range)
        );
    }
    Ok(())
}
#[test]
fn all_six_localisation_presence_bits_preserve_partial_hints() -> TestResult {
    let names = [
        N::XSmallest,
        N::XLargest,
        N::YSmallest,
        N::YLargest,
        N::DiameterSmallest,
        N::DiameterLargest,
    ];
    for mask in 0u8..64 {
        let o = owned(&format!("localisation_presence_{mask}"))?;
        let v = o.view()?;
        for (i, n) in names.iter().enumerate() {
            assert_eq!(
                v.root().unsigned(*n),
                if mask & (1 << i) != 0 { Some(1) } else { None }
            );
        }
    }
    Ok(())
}
#[test]
fn every_roll_angle_and_uncertainty_wire_value_is_bounded_without_degree_conversion() -> TestResult
{
    use rmrtd_core::dg::encoding::encode_lds_envelope;
    for n in 0..=u16::MAX {
        let b = n.to_be_bytes();
        let content = if n <= 127 {
            vec![b[1]]
        } else if n <= 255 {
            vec![0, b[1]]
        } else if n <= 32767 {
            b.to_vec()
        } else {
            vec![0, b[0], b[1]]
        };
        let angle = encode_lds_envelope(0x80, &content)?;
        let uncertainty = encode_lds_envelope(0x81, &content)?;
        for fs in [
            &[angle.as_slice()][..],
            &[&[0x80, 1, 0][..], uncertainty.as_slice()][..],
        ] {
            assert_eq!(
                IrisBlock::new(K::RollAngle, fs).err(),
                if n == 65535 { Some(R::Range) } else { None }
            );
        }
    }
    Ok(())
}
#[test]
fn common_metadata_uses_shared_models_and_capture_model_is_optional() -> TestResult {
    let o = owned("representation_1")?;
    let v = o.view()?;
    for name in [N::CaptureDate, N::Quality, N::Pad] {
        assert!(matches!(
            v.root().field(name).map(|v| v.value()),
            Some(IrisValue::Common(_))
        ));
    }
    assert!(
        matches!(v.root().field(N::Pad).map(|v|v.value()),Some(IrisValue::Common(CommonData::PadData(p)))if p.decision().is_some())
    );
    let capture = IrisBlock::new(K::CaptureDevice, &[])?;
    assert!(capture.view()?.root().fields().is_empty());
    let c = v.root().child(N::CaptureDevice).ok_or(TestError::Fixture)?;
    assert!(c.field(N::Model).is_some());
    assert!(c.field(N::Certifications).is_some());
    Ok(())
}
#[test]
fn image_identification_and_explicit_inspection_have_separate_claims() -> TestResult {
    for (id, format, mime) in [
        ("image_format_0", F::Pgm, "image/x-portable-graymap"),
        ("image_format_1", F::Ppm, "image/x-portable-pixmap"),
        ("image_format_2", F::Png, "image/png"),
        ("image_format_3", F::Jpeg2000Lossless, "image/jp2"),
        ("image_format_4", F::Jpeg2000Lossy, "image/jp2"),
    ] {
        let o = owned(id)?;
        let v = o.view()?;
        let images = v.images()?;
        assert_eq!(images[0].format(), Some(format));
        assert_eq!(images[0].known_mime(), Some(mime));
        if matches!(format, F::Pgm | F::Ppm | F::Png) {
            assert_eq!(
                images[0].inspect(ImageInspectionPolicy::default()).err(),
                Some(R::UnsupportedInspection)
            );
        }
    }
    for id in ["representation_0", "image_jp2", "image_rgb_24"] {
        let o = owned(id)?;
        let v = o.view()?;
        let report = v.images()?[0].inspect(ImageInspectionPolicy::default())?;
        assert_eq!((report.width(), report.height()), (2, 2));
    }
    for id in ["image_rgb_8", "bit_depth_24", "image_vga_mismatch"] {
        let o = owned(id)?;
        assert_eq!(
            o.view()?.images()?[0]
                .inspect(ImageInspectionPolicy::default())
                .err(),
            Some(R::ImageHeaderMismatch)
        );
    }
    let o = owned("bit_depth_16")?;
    assert_eq!(
        o.view()?.images()?[0]
            .inspect(ImageInspectionPolicy::default())
            .err(),
        Some(R::UnsupportedInspection)
    );
    let o = owned("representation_opaque_format")?;
    let v = o.view()?;
    assert_eq!(v.images()?[0].format(), None);
    assert_eq!(v.images()?[0].known_mime(), None);
    assert_eq!(
        v.images()?[0]
            .inspect(ImageInspectionPolicy::default())
            .err(),
        Some(R::UnsupportedInspection)
    );
    Ok(())
}
