// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{J2K, JP2, jp2_box, marker_segment};
use rmrtd_core::errors::{DataGroupValidationError, DisplayedImageErrorReason as Reason};
use rmrtd_core::models::image_inspection::{ImageInspectionPolicy, inspect_image};
fn index(marker: u16, offset: usize) -> Result<usize, Reason> {
    marker_segment(J2K, marker)
        .ok_or(Reason::InvalidImage)?
        .checked_add(offset)
        .ok_or(Reason::ArithmeticOverflow)
}
#[test]
fn every_truncated_codestream_and_box_file_fails() {
    for image in [J2K, JP2] {
        for length in 0..image.len() {
            assert!(inspect_image(&image[..length], ImageInspectionPolicy::default()).is_err());
        }
    }
}
#[test]
fn supported_rgb_jp2_preserves_channel_count() -> Result<(), Reason> {
    let report = inspect_image(
        include_bytes!("../../../../vectors/positive/displayed_rgb.jp2"),
        ImageInspectionPolicy::default(),
    )?;
    assert_eq!(report.components(), 3);
    Ok(())
}
#[test]
fn siz_shape_components_and_origins_are_checked() -> Result<(), Reason> {
    for (relative, value, reason) in [
        (3, 1, Reason::InvalidImage),
        (4, 1, Reason::UnsupportedCoding),
        (5, 1, Reason::UnsupportedCoding),
        (9, 0, Reason::InvalidDimensions),
        (17, 1, Reason::UnsupportedCoding),
        (39, 9, Reason::UnsupportedCoding),
    ] {
        let mut image = J2K.to_vec();
        image[index(0xff51, relative)?] = value;
        if relative == 9 {
            let start = index(0xff51, 6)?;
            let end = start.checked_add(4).ok_or(Reason::ArithmeticOverflow)?;
            image[start..end].fill(0);
        }
        assert_eq!(
            inspect_image(&image, ImageInspectionPolicy::default()).err(),
            Some(reason)
        );
    }
    Ok(())
}
#[test]
fn coding_quantization_and_tile_part_bounds_have_typed_failures() -> Result<(), Reason> {
    for (marker, relative, value, reason) in [
        (0xff52, 4, 1, Reason::UnsupportedCoding),
        (0xff52, 5, 5, Reason::InvalidImage),
        (0xff52, 7, 0, Reason::InvalidImage),
        (0xff52, 9, 33, Reason::InvalidImage),
        (0xff5c, 4, 3, Reason::UnsupportedCoding),
        (0xff90, 4, 1, Reason::UnsupportedCoding),
        (0xff90, 10, 1, Reason::UnsupportedCoding),
        (0xff90, 11, 2, Reason::UnsupportedCoding),
    ] {
        let mut image = J2K.to_vec();
        image[index(marker, relative)?] = value;
        assert_eq!(
            inspect_image(&image, ImageInspectionPolicy::default()).err(),
            Some(reason)
        );
    }
    let mut short = J2K.to_vec();
    let start = index(0xff90, 6)?;
    let end = start.checked_add(4).ok_or(Reason::ArithmeticOverflow)?;
    short[start..end].copy_from_slice(&14_u32.to_be_bytes());
    assert_eq!(
        inspect_image(&short, ImageInspectionPolicy::default()).err(),
        Some(Reason::InvalidImage)
    );
    Ok(())
}
#[test]
fn zero_length_last_tile_part_is_bounded_by_exact_eoc() -> Result<(), Reason> {
    let mut image = J2K.to_vec();
    let start = index(0xff90, 6)?;
    let end = start.checked_add(4).ok_or(Reason::ArithmeticOverflow)?;
    image[start..end].fill(0);
    inspect_image(&image, ImageInspectionPolicy::default())?;
    image.push(0);
    assert!(inspect_image(&image, ImageInspectionPolicy::default()).is_err());
    Ok(())
}
#[test]
fn jp2_image_header_must_agree_with_codestream() -> Result<(), Reason> {
    let mut image = JP2.to_vec();
    let kind = image
        .windows(4)
        .position(|b| b == b"ihdr")
        .ok_or(Reason::InvalidImage)?;
    let position = kind.checked_add(11).ok_or(Reason::ArithmeticOverflow)?;
    image[position] = 3;
    assert_eq!(
        inspect_image(&image, ImageInspectionPolicy::default()).err(),
        Some(Reason::HeaderMismatch)
    );
    Ok(())
}
#[test]
fn box_extents_extended_lengths_and_terminal_lengths_are_checked()
-> Result<(), DataGroupValidationError> {
    let code = JP2
        .windows(4)
        .position(|b| b == b"jp2c")
        .ok_or(Reason::InvalidImage)?;
    let start = code.checked_sub(4).ok_or(Reason::ArithmeticOverflow)?;
    let mut terminal = JP2.to_vec();
    terminal[start..code].fill(0);
    inspect_image(&terminal, ImageInspectionPolicy::default())?;
    let mut extended = JP2[..start].to_vec();
    extended.extend_from_slice(&1_u32.to_be_bytes());
    extended.extend_from_slice(b"jp2c");
    let value_start = code.checked_add(4).ok_or(Reason::ArithmeticOverflow)?;
    let value = &JP2[value_start..];
    let length = u64::try_from(value.len())
        .map_err(|_| Reason::ArithmeticOverflow)?
        .checked_add(16)
        .ok_or(Reason::ArithmeticOverflow)?;
    extended.extend_from_slice(&length.to_be_bytes());
    extended.extend_from_slice(value);
    inspect_image(&extended, ImageInspectionPolicy::default())?;
    let mut malformed = JP2.to_vec();
    malformed[start..code].copy_from_slice(&7_u32.to_be_bytes());
    assert_eq!(
        inspect_image(&malformed, ImageInspectionPolicy::default()).err(),
        Some(Reason::InvalidImage)
    );
    let mut extra = JP2.to_vec();
    extra.extend_from_slice(&jp2_box(b"jp2c", J2K)?);
    assert_eq!(
        inspect_image(&extra, ImageInspectionPolicy::default()).err(),
        Some(Reason::UnsupportedCoding)
    );
    Ok(())
}
#[test]
fn box_order_colour_and_structure_budgets_are_enforced() -> Result<(), DataGroupValidationError> {
    let mut bad = JP2.to_vec();
    bad[16] = b'X';
    assert_eq!(
        inspect_image(&bad, ImageInspectionPolicy::default()).err(),
        Some(Reason::InvalidImage)
    );
    let mut colour = JP2.to_vec();
    let at = colour
        .windows(4)
        .position(|b| b == b"colr")
        .ok_or(Reason::InvalidImage)?
        .checked_add(4)
        .ok_or(Reason::ArithmeticOverflow)?;
    colour[at] = 2;
    assert_eq!(
        inspect_image(&colour, ImageInspectionPolicy::default()).err(),
        Some(Reason::UnsupportedCoding)
    );
    let mut many = JP2.to_vec();
    for _ in 0..64 {
        many.extend_from_slice(&jp2_box(b"free", &[])?);
    }
    assert_eq!(
        inspect_image(&many, ImageInspectionPolicy::default()).err(),
        Some(Reason::StructureLimit)
    );
    Ok(())
}
