// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::errors::FaceErrorReason as Reason;
use rmrtd_core::models::face_record::{FaceImage, FaceImageHeader, FaceRecord, FaceRecordView};

const POSE_ANGLES_START: usize = 28;
const POSE_UNCERTAINTIES_START: usize = 31;
const POSE_FIELDS_END: usize = 34;
const AXES: usize = 3;
const MAX_ENCODED_ANGLE: u8 = 180;
const MAX_ENCODED_UNCERTAINTY: u8 = 181;
const JPEG: &[u8] = include_bytes!("../../../vectors/positive/displayed_gray.jpg");

#[test]
fn every_axis_retains_every_angle_uncertainty_pair() -> Result<(), Reason> {
    let attributes = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // Facial attributes.
        0, 0, 0, 2, 0, 2, 3, 0, 0, 0, 0, 0, // Two-pixel grayscale image.
    ];
    let header = FaceImageHeader::parse(&attributes)?;
    let image = FaceImage::new(&header, &[], JPEG)?;
    let record = FaceRecord::new(&[image])?;
    let mut raw = record.raw().to_vec();
    for axis in 0..AXES {
        raw.get_mut(POSE_ANGLES_START..POSE_FIELDS_END)
            .ok_or(Reason::Truncated)?
            .fill(0);
        let angle_offset = POSE_ANGLES_START
            .checked_add(axis)
            .ok_or(Reason::ArithmeticOverflow)?;
        let uncertainty_offset = POSE_UNCERTAINTIES_START
            .checked_add(axis)
            .ok_or(Reason::ArithmeticOverflow)?;
        for angle in 0..=u8::MAX {
            for uncertainty in 0..=u8::MAX {
                *raw.get_mut(angle_offset).ok_or(Reason::Truncated)? = angle;
                *raw.get_mut(uncertainty_offset).ok_or(Reason::Truncated)? = uncertainty;
                let view = FaceRecordView::read(&raw)?;
                let image = view.images().first().ok_or(Reason::ImageCount)?;
                let pose = image.header().pose();
                assert_eq!(pose.encoded_angles()[axis], angle);
                assert_eq!(pose.encoded_uncertainties()[axis], uncertainty);
                assert_eq!(image.image_bytes(), JPEG);
                assert_eq!(view.raw(), raw);

                // Reading retains evidence. Interpreting that evidence as a
                // meaningful physical pose remains an explicit validation step.
                let expected = if angle > MAX_ENCODED_ANGLE {
                    Err(Reason::Pose)
                } else if uncertainty > MAX_ENCODED_UNCERTAINTY {
                    Err(Reason::PoseUncertainty)
                } else {
                    Ok(())
                };
                assert_eq!(view.validate_metadata(), expected);
                if angle > MAX_ENCODED_ANGLE {
                    assert_eq!(pose.angle_degrees()[axis], None);
                }
                if uncertainty > MAX_ENCODED_UNCERTAINTY {
                    assert_eq!(pose.uncertainty_degrees()[axis], None);
                }
            }
        }
    }
    Ok(())
}
