// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{J2K, JP2, JPEG, header, image, record};
use rmrtd_core::errors::FaceErrorReason as Reason;
use rmrtd_core::models::face_record::{
    FaceImageHeader, FaceProperties, FaceRecordView, LandmarkView, MAX_FACE_DIMENSION,
};
use rmrtd_core::models::image_inspection::ImageInspectionPolicy;

#[test]
fn all_byte_code_domains_distinguish_registered_reserved_and_vendor_values() {
    for value in 0..=u8::MAX {
        for (offset, accepted, reason) in [
            (0, matches!(value, 0..=2 | 255), Reason::Sex),
            (1, matches!(value, 0..=7 | 255), Reason::EyeColour),
            (2, matches!(value, 0..=7 | 255), Reason::HairColour),
            (14, value <= 2, Reason::ImageType),
            (15, value <= 1, Reason::ImageEncoding),
            (20, matches!(value,0..=4|128..=255), Reason::ColourSpace),
            (21, matches!(value,0..=7|128..=255), Reason::SourceType),
        ] {
            let mut raw = header(0);
            raw[offset] = value;
            assert_eq!(
                FaceImageHeader::parse(&raw).err(),
                if accepted { None } else { Some(reason) },
                "offset {offset}, code {value}"
            );
        }
    }
}
#[test]
fn every_expression_code_has_a_defined_disposition() {
    for code in 0..=u16::MAX {
        let mut raw = header(0);
        raw[6..8].copy_from_slice(&code.to_be_bytes());
        assert_eq!(
            FaceImageHeader::parse(&raw).err(),
            if code <= 7 || code >= 0x8000 {
                None
            } else {
                Some(Reason::Expression)
            }
        );
    }
}
#[test]
fn pose_and_uncertainty_have_distinct_domains_and_unspecified_values() -> Result<(), Reason> {
    for value in 0..=255 {
        for offset in 8..14 {
            let mut raw = header(0);
            raw[offset] = value;
            let (max, reason) = if offset < 11 {
                (180, Reason::Pose)
            } else {
                (181, Reason::PoseUncertainty)
            };
            assert_eq!(
                FaceImageHeader::parse(&raw).err(),
                if value <= max { None } else { Some(reason) }
            );
        }
    }
    let mut raw = header(0);
    raw[8..14].copy_from_slice(&[0, 1, 91, 0, 1, 181]);
    let protected = FaceImageHeader::parse(&raw)?;
    let pose = protected.view()?.pose();
    assert_eq!(pose.angle_degrees(), [None, Some(0), Some(-180)]);
    assert_eq!(pose.uncertainty_degrees(), [None, Some(0), Some(180)]);
    Ok(())
}
#[test]
fn properties_are_a_qualified_bitset_and_frontal_images_cannot_blink() -> Result<(), Reason> {
    for mask in 0..4096 {
        assert_eq!(
            FaceProperties::from_bits(mask).is_ok(),
            mask == 0 || mask <= 0x7ff && mask & 1 == 1
        );
    }
    let mut raw = header(0);
    raw[5] = 3;
    assert_eq!(
        FaceImageHeader::parse(&raw)?.view()?.properties()?.bits(),
        3
    );
    raw[5] = 33;
    FaceImageHeader::parse(&raw)?;
    for kind in [1, 2] {
        raw[14] = kind;
        assert_eq!(FaceImageHeader::parse(&raw).err(), Some(Reason::Properties));
    }
    Ok(())
}
#[test]
fn dimensions_quality_and_device_boundaries_are_independent() -> Result<(), Reason> {
    for offset in [16, 18] {
        let mut raw = header(0);
        raw[offset..offset + 2].fill(0);
        assert_eq!(FaceImageHeader::parse(&raw).err(), Some(Reason::Dimensions));
    }
    let mut raw = header(0);
    raw[16..18].copy_from_slice(&MAX_FACE_DIMENSION.to_be_bytes());
    FaceImageHeader::parse(&raw)?;
    raw[18..20].copy_from_slice(&MAX_FACE_DIMENSION.to_be_bytes());
    assert_eq!(
        FaceImageHeader::parse(&raw).err(),
        Some(Reason::DimensionLimit)
    );
    raw = header(0);
    raw[16..18].copy_from_slice(
        &MAX_FACE_DIMENSION
            .checked_add(1)
            .ok_or(Reason::ArithmeticOverflow)?
            .to_be_bytes(),
    );
    assert_eq!(
        FaceImageHeader::parse(&raw).err(),
        Some(Reason::DimensionLimit)
    );
    let mut raw = header(0);
    raw[22..24].copy_from_slice(&u16::MAX.to_be_bytes());
    assert_eq!(
        FaceImageHeader::parse(&raw)?.view()?.device_type(),
        u16::MAX
    );
    for quality in [1, 100, 65535] {
        raw[24..26].copy_from_slice(&u16::to_be_bytes(quality));
        assert_eq!(FaceImageHeader::parse(&raw).err(), Some(Reason::Quality));
    }
    Ok(())
}
#[test]
fn all_landmark_codes_match_the_selected_registered_identifier_tables() {
    let mpeg: &[u8] = &[
        0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x31,
        0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x41, 0x42,
        0x43, 0x44, 0x45, 0x46, 0x51, 0x52, 0x53, 0x54, 0x61, 0x62, 0x63, 0x64, 0x71, 0x81, 0x82,
        0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
        0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
        0xa8, 0xa9, 0xaa, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xc1, 0xc2, 0xc3, 0xc4,
    ];
    let anthropometric: &[u8] = &[
        0x11, 0x12, 0x13, 0x15, 0x16, 0x17, 0x18, 0x19, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x29, 0x2a, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x41,
        0x42, 0x43, 0x44, 0x51, 0x52, 0x53, 0x54, 0x56, 0x57, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e,
        0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78,
        0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x81, 0x82,
    ];
    for kind in [1, 2, 3] {
        for code in 0..=255 {
            let accepted = if kind == 1 { mpeg } else { anthropometric }.contains(&code);
            assert_eq!(
                LandmarkView::parse(&[kind, code, 0, 1, 0, 1, 0, 0]).err(),
                if accepted {
                    None
                } else {
                    Some(Reason::LandmarkCode)
                }
            );
        }
    }
}
#[test]
fn landmarks_retain_ignored_bytes_and_3d_coordinates_without_geometric_claims() -> Result<(), Reason>
{
    for kind in 0..=255 {
        let raw = [kind, 0x21, 0, 1, 0, 1, 0x12, 0x34];
        assert_eq!(
            LandmarkView::parse(&raw).err(),
            if (1..=3).contains(&kind) {
                None
            } else {
                Some(Reason::LandmarkType)
            }
        );
    }
    for kind in [1, 2, 3] {
        let raw = [kind, 0x21, 0, 1, 0, 1, 0x12, 0x34];
        let point = LandmarkView::parse(&raw)?;
        assert_eq!(point.raw(), raw);
        assert_eq!(point.major_code(), 2);
        assert_eq!(point.minor_code(), 1);
        assert_eq!(point.z(), if kind == 3 { Some(0x1234) } else { None });
        FaceRecordView::parse(&record(&[image(&header(0), &[raw], JPEG)?])?)?;
    }
    for kind in [1, 2, 3] {
        let raw = [kind, 0x21, 0xff, 0xff, 0xff, 0xff, 0, 0];
        assert_eq!(
            FaceRecordView::parse(&record(&[image(&header(0), &[raw], JPEG)?])?).err(),
            if kind == 3 {
                None
            } else {
                Some(Reason::LandmarkPosition)
            }
        );
    }
    for kind in [1, 2, 3] {
        for code in [0, 0x10, 0xff] {
            assert_eq!(
                LandmarkView::parse(&[kind, code, 0, 0, 0, 0, 0, 0]).err(),
                Some(Reason::LandmarkCode)
            );
        }
    }
    Ok(())
}
#[test]
fn image_inspection_checks_actual_headers_separately_from_identification() -> Result<(), Reason> {
    for (encoding, bytes) in [(0, JPEG), (1, JP2), (1, J2K)] {
        let wire = record(&[image(&header(encoding), &[], bytes)?])?;
        let view = FaceRecordView::parse(&wire)?;
        let report = view.images()[0].inspect(ImageInspectionPolicy::default())?;
        assert_eq!(report.width(), 2);
        assert_eq!(report.height(), 2);
        let policy = ImageInspectionPolicy::new(1, 1, 1).map_err(Reason::Inspection)?;
        assert_eq!(
            view.images()[0].inspect(policy).err(),
            Some(Reason::Inspection(
                rmrtd_core::errors::DisplayedImageErrorReason::DimensionLimit
            ))
        );
        let mut raw = header(encoding);
        raw[17] = 3;
        let wire = record(&[image(&raw, &[], bytes)?])?;
        assert_eq!(
            FaceRecordView::parse(&wire)?.images()[0]
                .inspect(ImageInspectionPolicy::default())
                .err(),
            Some(Reason::ImageHeaderMismatch)
        );
        raw[17] = 2;
        raw[20] = 1;
        let wire = record(&[image(&raw, &[], bytes)?])?;
        assert_eq!(
            FaceRecordView::parse(&wire)?.images()[0]
                .inspect(ImageInspectionPolicy::default())
                .err(),
            Some(Reason::ImageHeaderMismatch)
        );
    }
    let wire = record(&[image(
        &header(0),
        &[],
        &[255, 216, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    )?])?;
    assert!(matches!(
        FaceRecordView::parse(&wire)?.images()[0].inspect(ImageInspectionPolicy::default()),
        Err(Reason::Inspection(_))
    ));
    assert_eq!(
        FaceRecordView::parse(&record(&[image(&header(1), &[], JPEG)?])?).err(),
        Some(Reason::ImageEncoding)
    );
    Ok(())
}
