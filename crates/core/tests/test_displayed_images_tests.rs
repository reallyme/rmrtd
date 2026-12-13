// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "displayed_images/test_containers.rs"]
mod containers;
#[path = "displayed_images/test_jpeg.rs"]
mod jpeg;
#[path = "displayed_images/test_jpeg2000.rs"]
mod jpeg2000;
#[path = "displayed_images/test_properties.rs"]
mod properties;
#[path = "displayed_images/test_support.rs"]
mod support;
use rmrtd_core::dg::displayed_images::{DisplayedImage, DisplayedImageKind};
use rmrtd_core::errors::{DataGroupValidationError, DisplayedImageErrorReason as Reason};
use rmrtd_core::models::ImageMimeType;
use rmrtd_core::models::image_inspection::{
    ImageInspectionDepth, ImageInspectionPolicy, inspect_image,
};
use support::{J2K, JP2, JPEG};
use zeroize::{Zeroize, ZeroizeOnDrop};
#[test]
fn independently_encoded_images_have_known_protected_header_metadata() -> Result<(), Reason> {
    for (bytes, mime) in [
        (JPEG, ImageMimeType::Jpeg),
        (JP2, ImageMimeType::Jpeg2000),
        (J2K, ImageMimeType::Jpeg2000),
    ] {
        let metadata = inspect_image(bytes, ImageInspectionPolicy::default())?;
        assert_eq!(metadata.width(), 2);
        assert_eq!(metadata.height(), 2);
        assert_eq!(metadata.components(), 1);
        assert_eq!(metadata.mime_type(), mime);
        assert_eq!(metadata.depth(), ImageInspectionDepth::FramingAndHeader);
    }
    Ok(())
}
#[test]
fn dimension_policy_is_explicit_and_applies_to_each_supported_format() -> Result<(), Reason> {
    assert_eq!(
        ImageInspectionPolicy::new(0, 1, 1).err(),
        Some(Reason::InvalidPolicy)
    );
    assert_eq!(
        ImageInspectionPolicy::new(1, 1, 0).err(),
        Some(Reason::InvalidPolicy)
    );
    assert_eq!(
        ImageInspectionPolicy::new(1, 1, 67_108_865).err(),
        Some(Reason::InvalidPolicy)
    );
    for image in [JPEG, JP2, J2K] {
        assert_eq!(
            inspect_image(image, ImageInspectionPolicy::new(1, 2, 4)?).err(),
            Some(Reason::DimensionLimit)
        );
        assert_eq!(
            inspect_image(image, ImageInspectionPolicy::new(2, 1, 4)?).err(),
            Some(Reason::DimensionLimit)
        );
        assert_eq!(
            inspect_image(image, ImageInspectionPolicy::new(2, 2, 3)?).err(),
            Some(Reason::DimensionLimit)
        );
    }
    Ok(())
}
#[test]
fn evidence_and_inspection_metadata_have_independent_erasure_and_redaction() -> Result<(), Reason> {
    fn protected<T: ZeroizeOnDrop>(_: &T) {}
    let image = DisplayedImage::new(DisplayedImageKind::Portrait, JPEG)?;
    let mut metadata = image.inspect(ImageInspectionPolicy::default())?;
    protected(&image);
    protected(&metadata);
    assert!(!format!("{image:?} {metadata:?}").contains("JFIF"));
    let copy = image.clone();
    drop(image);
    assert_eq!(copy.bytes(), JPEG);
    metadata.zeroize();
    assert_eq!(metadata.width(), 0);
    assert_eq!(metadata.height(), 0);
    Ok(())
}
#[test]
fn detail_images_can_request_inspection_without_changing_raw_evidence()
-> Result<(), DataGroupValidationError> {
    let child = rmrtd_core::dg::encoding::encode_lds_envelope(0x5f1d, JPEG)?;
    let mut body = rmrtd_core::dg::encoding::encode_lds_envelope(0x5c, &[0x5f, 0x1d])?.to_vec();
    body.extend_from_slice(&child);
    let wire = rmrtd_core::dg::encoding::encode_lds_envelope(0x6c, &body)?;
    let parsed = rmrtd_core::dg::dg12::validate_dg12(&wire)?;
    let image = parsed
        .details()
        .image(rmrtd_core::dg::additional_details::DetailTag::FrontImage)
        .ok_or(Reason::ImageTag)?;
    assert_eq!(image.inspect(ImageInspectionPolicy::default())?.width(), 2);
    assert_eq!(image.bytes().as_slice(), JPEG);
    Ok(())
}
