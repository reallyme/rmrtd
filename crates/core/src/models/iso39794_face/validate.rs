// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    FaceAlternative, FaceBlockKind as K, FaceFieldName as N, FaceNode, FaceProfile,
    ModernFaceImageView,
};
use crate::errors::{CommonBiometricErrorReason as C, ModernFaceErrorReason as R};
pub(super) fn node(node: &FaceNode<'_>, profile: FaceProfile) -> Result<(), R> {
    match node.kind() {
        K::Image2D => ModernFaceImageView::from_node(node)?.identify()?,
        K::ImageSize => {
            let w = node.unsigned(N::Width).ok_or(C::MissingField)?.to_u64()?;
            let h = node.unsigned(N::Height).ok_or(C::MissingField)?.to_u64()?;
            if w > u64::from(crate::models::face_record::MAX_FACE_DIMENSION)
                || h > u64::from(crate::models::face_record::MAX_FACE_DIMENSION)
                || w.checked_mul(h).ok_or(R::Arithmetic)?
                    > crate::models::face_record::MAX_FACE_PIXELS
            {
                return Err(R::DimensionLimit);
            }
        }
        K::Data => {
            let reps = node.children(N::Representations).ok_or(C::MissingField)?;
            // Local ambiguity policy: identifiers in one received record are
            // unique. External derivation/session references remain untrusted claims.
            for (i, rep) in reps.iter().enumerate() {
                let id = rep
                    .unsigned(N::RepresentationId)
                    .ok_or(C::MissingField)?
                    .magnitude();
                if reps[..i].iter().any(|r| {
                    r.unsigned(N::RepresentationId)
                        .is_some_and(|n| n.magnitude() == id)
                }) {
                    return Err(R::DuplicateRepresentation);
                }
            }
        }
        K::Representation => representation(node, profile)?,
        _ => {}
    }
    Ok(())
}
fn representation(node: &FaceNode<'_>, profile: FaceProfile) -> Result<(), R> {
    let image = node.child(N::ImageRepresentation).ok_or(C::MissingField)?;
    if image.alternative() != Some(FaceAlternative::Image2D) {
        if profile == FaceProfile::EmrtdPrimary {
            return Err(R::Profile);
        }
        return Ok(());
    }
    let data = image.child(N::Image2D).ok_or(C::MissingField)?;
    let image = ModernFaceImageView::from_node(data)?;
    if let Some((w, h)) = image.dimensions()?
        && let Some(landmarks) = node.children(N::Landmarks)
    {
        for landmark in landmarks {
            if let Some(coordinates) = landmark
                .child(N::LandmarkCoordinates)
                .and_then(|v| v.child(N::TextureCoordinates))
            {
                // Texture coordinates explicitly use pixels. Cartesian coordinate
                // domains retain their own units and are not silently reinterpreted.
                for (name, bound) in [(N::UInPixel, w), (N::VInPixel, h)] {
                    if bound != 0
                        && coordinates
                            .unsigned(name)
                            .ok_or(C::MissingField)?
                            .to_u64()
                            .map_or(true, |v| v >= u64::from(bound))
                    {
                        return Err(R::CoordinateBounds);
                    }
                }
            }
        }
    }
    Ok(())
}
