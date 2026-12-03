// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{JPEG, header, image, record};
use proptest::prelude::{any, prop_assert, proptest};
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::errors::FaceErrorReason as Reason;
use rmrtd_core::models::face_record::{
    FaceImage, FaceImageHeader, FacePose, FaceProperties, FaceRecord, FaceRecordView, Landmark,
    LandmarkView,
};
use zeroize::{Zeroize, ZeroizeOnDrop};
#[test]
fn all_owned_biometric_values_have_erasing_ownership() {
    fn erasing<T: ZeroizeOnDrop>() {}
    erasing::<FaceImage>();
    erasing::<FaceImageHeader>();
    erasing::<FacePose>();
    erasing::<FaceProperties>();
    erasing::<FaceRecord>();
    erasing::<Landmark>();
}
#[test]
fn protected_clones_are_independent_and_diagnostics_are_redacted() -> Result<(), Reason> {
    let wire = record(&[image(&header(0), &[], JPEG)?])?;
    let mut owner = FaceRecord::parse(&wire)?;
    let clone = owner.clone();
    owner.zeroize();
    assert!(owner.raw().is_empty());
    assert_eq!(owner.view().err(), Some(Reason::Truncated));
    assert_eq!(owner.encode_lds().err(), Some(Reason::Truncated));
    assert_eq!(clone.raw(), wire);
    assert_eq!(clone.encode_lds()?.as_slice(), wire);
    assert_eq!(format!("{clone:?}"), "FaceRecord([REDACTED])");
    assert_eq!(format!("{:?}", clone.view()?), "FaceRecordView([REDACTED])");
    assert_eq!(
        format!("{:?}", clone.view()?.images()[0]),
        "FaceImageView([REDACTED])"
    );
    let attrs = FaceImageHeader::parse(&header(0))?;
    assert_eq!(format!("{attrs:?}"), "FaceImageHeader([REDACTED])");
    let point = Landmark::parse(&[1, 0x21, 0, 1, 0, 1, 0, 0])?;
    assert_eq!(point.clone().raw(), point.raw());
    assert_eq!(format!("{point:?}"), "Landmark([REDACTED])");
    Ok(())
}
proptest! {
    #[test]
    fn arbitrary_inputs_are_bounded_and_never_panic(raw in proptest::collection::vec(any::<u8>(),0..4096)) {
        let _=FaceRecordView::parse(&raw);let _=FaceRecord::parse(&raw);let _=FaceImage::parse(&raw);let _=FaceImageHeader::parse(&raw);let _=LandmarkView::parse(&raw);
    }
    #[test]
    fn opaque_identified_bytes_have_exact_borrowed_and_owned_encodings(tail in proptest::collection::vec(any::<u8>(),9..2048)) {
        let mut payload=vec![255,216,255];payload.extend_from_slice(&tail);
        let wire=record(&[image(&header(0),&[],&payload)?])?;let owner=FaceRecord::parse(&wire)?;
        prop_assert!(owner.raw()==wire);prop_assert!(owner.view()?.images()[0].image_bytes()==payload);prop_assert!(owner.encode_lds()?.as_slice()==wire);
    }
}
