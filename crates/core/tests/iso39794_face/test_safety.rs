// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::corpus::{TestError, TestResult, bytes, case};
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::errors::ModernFaceErrorReason as R;
use rmrtd_core::models::iso39794_face::{
    FaceBlock, FaceBlockKind as K, FaceBlockView, FaceProfile, MAX_MODERN_FACE_BYTES,
};
#[test]
fn ownership_and_encoding_are_independently_erasing_and_redacted() -> TestResult {
    fn clears<T: zeroize::ZeroizeOnDrop>() {}
    clears::<FaceBlock>();
    clears::<FaceBlockView<'_>>();
    clears::<rmrtd_core::models::iso39794_face::FaceNode<'_>>();
    let raw = include_bytes!("../../../../vectors/iso39794_face/primary.der");
    let owner = FaceBlock::parse(K::Data, raw, FaceProfile::EmrtdPrimary)?;
    let encoded = owner.encode_lds()?;
    assert_eq!(encoded.as_slice(), raw);
    assert_ne!(encoded.as_ptr(), owner.raw().as_ptr());
    assert_eq!(format!("{owner:?}"), "FaceBlock([REDACTED])");
    let view = owner.view()?;
    assert_eq!(format!("{:?}", view.root()), "FaceNode([REDACTED])");
    drop(view);
    drop(owner);
    assert_eq!(encoded.as_slice(), raw);
    Ok(())
}
#[test]
fn byte_budget_is_checked_before_ownership() -> TestResult {
    let raw = vec![
        0u8;
        MAX_MODERN_FACE_BYTES
            .checked_add(1)
            .ok_or(TestError::Fixture)?
    ];
    assert_eq!(
        FaceBlock::parse(K::Data, &raw, FaceProfile::Iso).err(),
        Some(R::TooLarge)
    );
    Ok(())
}
#[test]
fn malformed_and_truncated_primary_evidence_cannot_gain_an_image() -> TestResult {
    let raw = include_bytes!("../../../../vectors/iso39794_face/primary.der");
    for end in 0..raw.len() {
        assert!(FaceBlockView::parse(K::Data, &raw[..end], FaceProfile::EmrtdPrimary).is_err());
    }
    let row = case("image_3d_rejected")?;
    let raw = bytes(&row.input_hex)?;
    assert_eq!(
        FaceBlockView::parse(K::ImageRepresentation, &raw, FaceProfile::Iso).err(),
        Some(R::UnsupportedRepresentation)
    );
    Ok(())
}
proptest::proptest! {
 #[test]
 fn bounded_arbitrary_input_never_panics(raw in proptest::collection::vec(proptest::prelude::any::<u8>(),0..8193)) {
  let _=FaceBlockView::parse(K::Data,&raw,FaceProfile::EmrtdPrimary);
  let _=FaceBlockView::parse(K::LandmarkKind,&raw,FaceProfile::Iso);
 }
}
