// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{JPEG, marker_segment};
use rmrtd_core::errors::DisplayedImageErrorReason as Reason;
use rmrtd_core::models::image_inspection::{ImageInspectionPolicy, inspect_image};
fn index(marker: u16, offset: usize) -> Result<usize, Reason> {
    marker_segment(JPEG, marker)
        .ok_or(Reason::InvalidImage)?
        .checked_add(offset)
        .ok_or(Reason::ArithmeticOverflow)
}
#[test]
fn every_truncated_jpeg_is_rejected() {
    for length in 0..JPEG.len() {
        assert!(inspect_image(&JPEG[..length], ImageInspectionPolicy::default()).is_err());
    }
}
#[test]
fn rgb_headers_and_real_progressive_profile_have_explicit_outcomes() -> Result<(), Reason> {
    let rgb = inspect_image(
        include_bytes!("../../../../vectors/positive/displayed_rgb.jpg"),
        ImageInspectionPolicy::default(),
    )?;
    assert_eq!(rgb.components(), 3);
    assert_eq!(
        inspect_image(
            include_bytes!("../../../../vectors/positive/displayed_progressive.jpg"),
            ImageInspectionPolicy::default()
        )
        .err(),
        Some(Reason::UnsupportedCoding)
    );
    Ok(())
}
#[test]
fn jfif_signature_version_density_and_thumbnail_relationships_are_checked() -> Result<(), Reason> {
    for (offset, value, reason) in [
        (6, b'X', Reason::UnsupportedCoding),
        (11, 2, Reason::UnsupportedCoding),
        (13, 3, Reason::InvalidImage),
        (14, 0, Reason::InvalidImage),
        (19, 1, Reason::InvalidImage),
    ] {
        let mut image = JPEG.to_vec();
        image[offset] = value;
        // A zero high density byte is already present; clear the low byte instead.
        if offset == 19 {
            image[18] = 1;
        }
        if offset == 14 {
            image[15] = 0;
        }
        assert_eq!(
            inspect_image(&image, ImageInspectionPolicy::default()).err(),
            Some(reason)
        );
    }
    Ok(())
}
#[test]
fn frame_dimensions_components_and_table_references_are_validated() -> Result<(), Reason> {
    for (relative, value, reason) in [
        (4, 12, Reason::UnsupportedCoding),
        (5, 0, Reason::InvalidDimensions),
        (9, 0, Reason::UnsupportedCoding),
        (10, 2, Reason::UnsupportedCoding),
        (11, 0, Reason::InvalidImage),
        (12, 4, Reason::InvalidImage),
    ] {
        let mut image = JPEG.to_vec();
        let offset = index(0xffc0, relative)?;
        image[offset] = value;
        if relative == 5 {
            image[index(0xffc0, 6)?] = 0;
        }
        assert_eq!(
            inspect_image(&image, ImageInspectionPolicy::default()).err(),
            Some(reason)
        );
    }
    Ok(())
}
#[test]
fn absent_quantization_and_huffman_tables_or_invalid_symbols_cannot_pass() -> Result<(), Reason> {
    for (marker, relative, value, reason) in [
        (0xffdb, 4, 1, Reason::InvalidImage),
        (0xffdb, 5, 0, Reason::InvalidImage),
        (0xffc4, 4, 2, Reason::InvalidImage),
        (0xffc4, 5, 255, Reason::InvalidImage),
        (0xffc4, 21, 12, Reason::InvalidImage),
    ] {
        let mut image = JPEG.to_vec();
        image[index(marker, relative)?] = value;
        assert_eq!(
            inspect_image(&image, ImageInspectionPolicy::default()).err(),
            Some(reason)
        );
    }
    let mut extended_destination = JPEG.to_vec();
    extended_destination[index(0xffc4, 4)?] = 2;
    extended_destination[index(0xffda, 6)?] = 0x20;
    assert_eq!(
        inspect_image(&extended_destination, ImageInspectionPolicy::default()).err(),
        Some(Reason::InvalidImage)
    );
    Ok(())
}
#[test]
fn scan_selector_spectral_values_and_missing_end_markers_fail() -> Result<(), Reason> {
    for (relative, value, reason) in [
        (4, 0, Reason::InvalidImage),
        (5, 2, Reason::InvalidImage),
        (6, 0x33, Reason::InvalidImage),
        (7, 1, Reason::UnsupportedCoding),
    ] {
        let mut image = JPEG.to_vec();
        image[index(0xffda, relative)?] = value;
        assert_eq!(
            inspect_image(&image, ImageInspectionPolicy::default()).err(),
            Some(reason)
        );
    }
    let mut trailing = JPEG.to_vec();
    trailing.push(0);
    assert_eq!(
        inspect_image(&trailing, ImageInspectionPolicy::default()).err(),
        Some(Reason::InvalidImage)
    );
    Ok(())
}
#[test]
fn truncated_marker_segments_and_missing_frame_do_not_escape_bounds() -> Result<(), Reason> {
    let mut bad_length = JPEG.to_vec();
    let offset = index(0xffdb, 2)?;
    let end = offset.checked_add(2).ok_or(Reason::ArithmeticOverflow)?;
    bad_length[offset..end].copy_from_slice(&u16::MAX.to_be_bytes());
    assert_eq!(
        inspect_image(&bad_length, ImageInspectionPolicy::default()).err(),
        Some(Reason::InvalidImage)
    );
    let mut no_frame = JPEG.to_vec();
    no_frame[index(0xffc0, 1)?] = 0xfe;
    assert_eq!(
        inspect_image(&no_frame, ImageInspectionPolicy::default()).err(),
        Some(Reason::InvalidImage)
    );
    Ok(())
}
#[test]
fn structure_inspection_does_not_claim_entropy_correctness() -> Result<(), Reason> {
    let start = index(0xffda, 2)?;
    let length = u16::from_be_bytes([
        JPEG[start],
        JPEG[start.checked_add(1).ok_or(Reason::ArithmeticOverflow)?],
    ]);
    let entropy = start
        .checked_add(usize::from(length))
        .ok_or(Reason::ArithmeticOverflow)?;
    let mut image = JPEG.to_vec();
    image[entropy] = 0x55;
    let report = inspect_image(&image, ImageInspectionPolicy::default())?;
    assert_eq!(
        report.depth(),
        rmrtd_core::models::image_inspection::ImageInspectionDepth::FramingAndHeader
    );
    Ok(())
}
