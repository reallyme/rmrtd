// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::corpus::{TestError, TestResult, bytes, case};
use rmrtd_core::dg::{
    dg2::{read_dg2_portrait, validate_dg2},
    encoding::encode_lds_envelope,
};
use rmrtd_core::models::iso39794_face::ModernFaceImageFormat;
fn dg2(records: &[&[u8]]) -> Result<Vec<u8>, TestError> {
    let count = u8::try_from(records.len()).map_err(|_| TestError::Fixture)?;
    let mut content = encode_lds_envelope(2, &[count])?.to_vec();
    for record in records {
        let header = encode_lds_envelope(
            0xa1,
            &[0x81, 1, 2, 0x82, 1, 0, 0x87, 2, 1, 1, 0x88, 2, 0, 0x2a],
        )?;
        let application = encode_lds_envelope(0xa1, record)?;
        let block = encode_lds_envelope(0x7f2e, &application)?;
        let bit = encode_lds_envelope(0x7f60, &[header.as_slice(), block.as_slice()].concat())?;
        content.extend_from_slice(&bit);
    }
    let group = encode_lds_envelope(0x7f61, &content)?;
    Ok(encode_lds_envelope(0x75, &group)?.to_vec())
}
#[test]
fn every_modern_bit_is_retained_with_its_correct_primary_or_additional_profile() -> TestResult {
    let first = include_bytes!("../../../../vectors/iso39794_face/primary.der");
    let second = include_bytes!("../../../../vectors/iso39794_face/additional.der");
    let raw = dg2(&[first, second])?;
    let parsed = validate_dg2(&raw)?;
    assert_eq!(read_dg2_portrait(&raw)?, parsed.image_data().as_slice());
    assert_eq!(parsed.nr_images(), 2);
    assert_eq!(parsed.modern_faces().len(), 2);
    assert!(parsed.face_records().is_empty());
    for (index, expected) in [first.as_slice(), second.as_slice()]
        .into_iter()
        .enumerate()
    {
        let face = &parsed.modern_faces()[index];
        assert_eq!(usize::from(face.template_index()), index);
        assert_eq!(face.raw(), expected);
    }
    let second = parsed.modern_faces()[1].view()?;
    assert_eq!(
        second.images()?[0].format(),
        Some(ModernFaceImageFormat::Png)
    );
    assert_eq!(
        parsed.primary_format(),
        rmrtd_core::dg::biometric::BiometricFormat::Face39794
    );
    assert_eq!(parsed.face_image_info().eye_color, None);
    assert_eq!(parsed.face_image_info().hair_color, None);
    assert_eq!(
        rmrtd_core::models::FaceImageInfo::from_dg2(&parsed).eye_color,
        None
    );
    Ok(())
}
#[test]
fn the_primary_restrictions_apply_to_the_first_bit_and_invalid_secondary_bits_fail() -> TestResult {
    let first = include_bytes!("../../../../vectors/iso39794_face/primary.der");
    let second = include_bytes!("../../../../vectors/iso39794_face/additional.der");
    assert_eq!(
        validate_dg2(&dg2(&[second])?).err(),
        Some(rmrtd_core::DataGroupValidationError::ModernFace(
            rmrtd_core::errors::ModernFaceErrorReason::Profile
        ))
    );
    assert!(read_dg2_portrait(&dg2(&[second])?).is_err());
    let invalid = bytes(&case("data_duplicate")?.input_hex)?;
    assert!(validate_dg2(&dg2(&[first, &invalid])?).is_err());
    assert!(read_dg2_portrait(&dg2(&[first, &invalid])?).is_err());
    Ok(())
}
#[test]
fn compatibility_clones_are_independent_erasing_modern_evidence() -> TestResult {
    fn clears<T: zeroize::ZeroizeOnDrop>() {}
    clears::<rmrtd_core::dg::dg2::Dg2ModernFace>();
    let raw = dg2(&[include_bytes!(
        "../../../../vectors/iso39794_face/primary.der"
    )])?;
    let a = validate_dg2(&raw)?;
    let b = a.clone();
    assert_ne!(
        a.modern_faces()[0].raw().as_ptr(),
        b.modern_faces()[0].raw().as_ptr()
    );
    drop(a);
    assert!(b.modern_faces()[0].view().is_ok());
    Ok(())
}
