// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::corpus::{TestError, TestResult};
use rmrtd_core::dg::biometric::Side;
use rmrtd_core::dg::dg4::{Dg4Validation, validate_dg4};
use rmrtd_core::errors::IrisErrorReason as R;
use rmrtd_core::models::iris_record::{
    IrisCoordinates, IrisImageInput, IrisRecord, IrisRecordView, IrisSubtypeInput,
    MAX_IRIS_RECORD_BYTES,
};
#[test]
fn byte_budgets_reject_before_ownership_or_count_allocations() -> TestResult {
    let length = MAX_IRIS_RECORD_BYTES
        .checked_add(1)
        .ok_or(TestError::Fixture)?;
    let oversized = vec![0; length];
    assert_eq!(
        IrisRecordView::parse(&oversized, IrisCoordinates::Rectilinear).err(),
        Some(R::TooLarge)
    );
    assert_eq!(
        IrisRecord::parse(&oversized, IrisCoordinates::Rectilinear).err(),
        Some(R::TooLarge)
    );
    Ok(())
}
#[test]
fn construction_rejects_invalid_metadata_and_empty_or_oversized_hierarchies() -> TestResult {
    let raw = include_bytes!("../../../../vectors/iris_record/single_iir.bin");
    let view = IrisRecordView::parse(raw, IrisCoordinates::Rectilinear)?;
    assert_eq!(
        IrisRecord::new(view.header().raw(), &[], IrisCoordinates::Rectilinear).err(),
        Some(R::EyeCount)
    );
    let empty = IrisSubtypeInput {
        eye: Side::Right,
        images: &[],
    };
    assert_eq!(
        IrisRecord::new(view.header().raw(), &[empty], IrisCoordinates::Rectilinear).err(),
        Some(R::ImageCount)
    );
    let mut h = *view.eyes()[0].images()[0].header();
    h[2] = 101;
    let image = IrisImageInput {
        header: &h,
        payload: view.eyes()[0].images()[0].image_bytes(),
    };
    let eye = IrisSubtypeInput {
        eye: Side::Right,
        images: &[image],
    };
    assert_eq!(
        IrisRecord::new(view.header().raw(), &[eye], IrisCoordinates::Rectilinear).err(),
        Some(R::Quality)
    );
    Ok(())
}
#[test]
fn owned_evidence_and_all_diagnostics_redact_biometrics() -> TestResult {
    fn requires_erasure<T: zeroize::ZeroizeOnDrop>() {}
    requires_erasure::<IrisRecord>();
    requires_erasure::<Dg4Validation>();
    let raw = include_bytes!("../../../../vectors/iris_record/single_iir.bin");
    let owned = IrisRecord::parse(raw, IrisCoordinates::Rectilinear)?;
    let view = owned.view()?;
    for value in [
        format!("{owned:?}"),
        format!("{view:?}"),
        format!("{:?}", view.header()),
        format!("{:?}", view.eyes()[0]),
        format!("{:?}", view.eyes()[0].images()[0]),
        format!(
            "{:?}",
            validate_dg4(include_bytes!(
                "../../../../vectors/iris_record/two_eye_dg4.bin"
            ))?
        ),
    ] {
        assert!(value.contains("[REDACTED]"));
        assert!(!value.contains("synthetic"));
    }
    assert_eq!(
        R::DeviceIdentifier.to_string(),
        "invalid capture device identifier"
    );
    assert!(std::mem::size_of::<R>() <= 16);
    Ok(())
}
#[test]
fn malformed_input_never_modifies_borrowed_received_bytes() -> TestResult {
    let mut raw = include_bytes!("../../../../vectors/iris_record/single_iir.bin").to_vec();
    raw[50] = 101;
    let before = raw.clone();
    assert_eq!(
        IrisRecord::parse(&raw, IrisCoordinates::Rectilinear).err(),
        Some(R::Quality)
    );
    assert_eq!(raw, before);
    Ok(())
}

#[test]
fn standalone_subtype_and_image_reject_prefixes_suffixes_and_oversize() -> TestResult {
    use rmrtd_core::models::iris_record::{IrisImageView, IrisSubtypeView};
    let raw = include_bytes!("../../../../vectors/iris_record/single_iir.bin");
    let view = IrisRecordView::parse(raw, IrisCoordinates::Rectilinear)?;
    let eye = &view.eyes()[0];
    let image = &eye.images()[0];
    for end in 0..eye.raw().len() {
        assert!(IrisSubtypeView::parse(&eye.raw()[..end], view.header()).is_err());
    }
    for end in 0..image.raw().len() {
        assert!(IrisImageView::parse(&image.raw()[..end], view.header()).is_err());
    }
    for length in [u32::MAX, i32::MAX.unsigned_abs()] {
        let mut wire = image.raw().to_vec();
        wire[7..11].copy_from_slice(&length.to_be_bytes());
        assert_eq!(
            IrisImageView::parse(&wire, view.header()).err(),
            Some(R::ImageLength)
        );
    }
    let mut extra = eye.raw().to_vec();
    extra.push(0);
    assert_eq!(
        IrisSubtypeView::parse(&extra, view.header()).err(),
        Some(R::ImageCount)
    );
    let large = vec![
        0;
        MAX_IRIS_RECORD_BYTES
            .checked_add(1)
            .ok_or(TestError::Fixture)?
    ];
    assert_eq!(
        IrisSubtypeView::parse(&large, view.header()).err(),
        Some(R::TooLarge)
    );
    assert_eq!(
        IrisImageView::parse(&large, view.header()).err(),
        Some(R::TooLarge)
    );
    Ok(())
}
