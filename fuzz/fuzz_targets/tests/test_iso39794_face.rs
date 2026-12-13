// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![no_main]
use libfuzzer_sys::fuzz_target;
use rmrtd_core::models::iso39794_face::{
    FaceBlock, FaceBlockKind as K, FaceBlockView, FaceEnumDomain as D, FaceEnumEncoding,
    FaceProfile,
};
use zeroize::Zeroizing;
const MAX_INPUT: usize = 8193;
const KINDS: [K; 41] = [
    K::Data,
    K::Representation,
    K::Image2D,
    K::Information2D,
    K::Capture2D,
    K::CaptureDevice,
    K::Spectral,
    K::Identity,
    K::Expression,
    K::Properties,
    K::Processing,
    K::Pose,
    K::Angle,
    K::ImageSize,
    K::Measurements,
    K::ColourMapping,
    K::ColourEntry,
    K::Coordinates2D,
    K::Coordinates3D,
    K::Texture,
    K::Landmark,
    K::LandmarkKind,
    K::LandmarkCoordinates,
    K::AnthropometricLandmark,
    K::ImageRepresentation,
    K::RepresentationList,
    K::LandmarkList,
    K::Coordinate2DList,
    K::ColourEntryList,
    K::Enumeration(D::Gender),
    K::Enumeration(D::EyeColour),
    K::Enumeration(D::HairColour),
    K::Enumeration(D::CaptureTechnology),
    K::Enumeration(D::ImageFormat),
    K::Enumeration(D::ImageKind),
    K::Enumeration(D::LossyAttempts),
    K::Enumeration(D::ColourSpace),
    K::Enumeration(D::Mpeg),
    K::Enumeration(D::AnthropometricName),
    K::Enumeration(D::AnthropometricPointName),
    K::Enumeration(D::AnthropometricPointId),
];
fn positive() -> bool {
    let bytes = include_bytes!("../../../vectors/iso39794_face/primary.der");
    matches!(
        FaceBlock::parse(K::Data, bytes, FaceProfile::EmrtdPrimary)
            .and_then(|b| b.view().and_then(|v| v.images().map(|i| i.len() == 1))),
        Ok(true)
    )
}
fuzz_target!(|input: &[u8]| {
    if input.len() > MAX_INPUT {
        return;
    }
    static POSITIVE: std::sync::Once = std::sync::Once::new();
    POSITIVE.call_once(|| assert!(positive()));
    let profile = match input.get(1).copied().unwrap_or(0) % 3 {
        0 => FaceProfile::Iso,
        1 => FaceProfile::EmrtdPrimary,
        _ => FaceProfile::EmrtdAdditional,
    };
    if let Some(first) = input.first() {
        let kind = KINDS[usize::from(*first) % KINDS.len()];
        let _ = FaceBlockView::parse(kind, input.get(2..).unwrap_or(&[]), profile);
    }
    if let Some(raw) = input.get(..4)
        && let Ok(raw) = <[u8; 4]>::try_from(raw)
    {
        let _ = FaceBlock::new_enumeration(
            D::Mpeg,
            u32::from_be_bytes(raw),
            FaceEnumEncoding::Fallback,
            &[],
            profile,
        );
    }
    let mut raw =
        Zeroizing::new(include_bytes!("../../../vectors/iso39794_face/primary.der").to_vec());
    if let Some(first) = input.first() {
        let at = usize::from(*first) % raw.len();
        let source = input.get(1..).unwrap_or(&[]);
        let Some(left) = raw.len().checked_sub(at) else {
            return;
        };
        let n = source.len().min(left);
        if let (Some(dest), Some(source)) = (
            at.checked_add(n).and_then(|end| raw.get_mut(at..end)),
            source.get(..n),
        ) {
            dest.copy_from_slice(source);
        }
        let _ = FaceBlockView::parse(K::Data, &raw, FaceProfile::EmrtdPrimary);
    }
});
