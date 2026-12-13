// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{FingerCodeDomain, FingerFieldName};
use crate::models::iso39794_common::BlockKind;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FingerBlockKind {
    Data,
    Representation,
    CaptureDevice,
    Sampling,
    Segmentation,
    Segment,
    Annotation,
    Coordinates2D,
    Enumeration(FingerCodeDomain),
    RepresentationList,
    SegmentationList,
    SegmentList,
    AnnotationList,
    CoordinateList,
}
#[derive(Clone, Copy)]
pub(super) enum Rule {
    Unsigned(u32),
    Boolean,
    Units,
    Image,
    Comments,
    Confidence,
    Code(FingerCodeDomain),
    Common(BlockKind),
    Block(FingerBlockKind),
    List(FingerBlockKind),
}
impl Rule {
    pub fn constructed(self) -> bool {
        !matches!(
            self,
            Self::Unsigned(_) | Self::Boolean | Self::Units | Self::Image
        )
    }
}
pub(super) struct Spec {
    pub name: FingerFieldName,
    pub rule: Rule,
    pub required: bool,
}
impl Spec {
    const fn new(name: FingerFieldName, rule: Rule, required: bool) -> Self {
        Self {
            name,
            rule,
            required,
        }
    }
}
// ISO/IEC 39794-4 Annex A.1 declares ordered IMPLICIT SEQUENCE fields. The
// CHOICE members still carry explicit wrappers under X.680 31.2.7(c).
pub(super) fn sequence(kind: FingerBlockKind) -> Option<(&'static [Spec], bool)> {
    use BlockKind as C;
    use FingerBlockKind as K;
    use FingerCodeDomain as D;
    use FingerFieldName as N;
    use Rule::{Block, Boolean, Code, Comments, Common, Confidence, Image, List, Units, Unsigned};
    Some(match kind {
        K::Data => (
            const {
                &[
                    Spec::new(N::Version, Common(C::Version), true),
                    Spec::new(N::Representations, List(K::Representation), true),
                ]
            },
            true,
        ),
        K::Representation => (
            const {
                &[
                    Spec::new(N::Position, Code(D::Position), true),
                    Spec::new(N::Impression, Code(D::Impression), true),
                    Spec::new(N::ImageFormat, Code(D::ImageFormat), true),
                    Spec::new(N::ImageBytes, Image, true),
                    Spec::new(N::CaptureDate, Common(C::DateTime), false),
                    Spec::new(N::CaptureDevice, Block(K::CaptureDevice), false),
                    Spec::new(N::Quality, Common(C::QualityList), false),
                    Spec::new(N::Sampling, Block(K::Sampling), false),
                    Spec::new(N::PositionComputed, Boolean, false),
                    Spec::new(N::Rotation, Unsigned(359), false),
                    Spec::new(N::RotatedToVertical, Boolean, false),
                    Spec::new(N::LossilyCompressed, Boolean, false),
                    Spec::new(N::Segmentations, List(K::Segmentation), false),
                    Spec::new(N::Annotations, List(K::Annotation), false),
                    Spec::new(N::Pad, Common(C::PadData), false),
                    Spec::new(N::Comments, Comments, false),
                    Spec::new(N::VendorData, Common(C::ExtendedDataList), false),
                ]
            },
            true,
        ),
        K::CaptureDevice => (
            const {
                &[
                    Spec::new(N::Model, Common(C::Registry), true),
                    Spec::new(N::Technology, Code(D::Technology), false),
                    Spec::new(N::Certifications, Common(C::RegistryList), false),
                ]
            },
            true,
        ),
        K::Sampling => (
            const {
                &[
                    Spec::new(N::SamplesPerUnit, Unsigned(65535), true),
                    Spec::new(N::UnitDimension, Units, true),
                ]
            },
            false,
        ),
        K::Segmentation => (
            const {
                &[
                    Spec::new(N::Algorithm, Common(C::Registry), true),
                    Spec::new(N::Segments, List(K::Segment), true),
                ]
            },
            true,
        ),
        K::Segment => (
            const {
                &[
                    Spec::new(N::Position, Code(D::Position), true),
                    Spec::new(N::Coordinates, List(K::Coordinates2D), true),
                    Spec::new(N::Orientation, Unsigned(255), false),
                    Spec::new(N::Quality, Common(C::QualityList), false),
                    Spec::new(N::Confidence, Confidence, false),
                ]
            },
            true,
        ),
        K::Annotation => (
            const {
                &[
                    Spec::new(N::Position, Code(D::Position), true),
                    Spec::new(N::AnnotationReason, Code(D::AnnotationReason), true),
                ]
            },
            true,
        ),
        K::Coordinates2D => (
            const {
                &[
                    Spec::new(N::X, Unsigned(65535), true),
                    Spec::new(N::Y, Unsigned(65535), true),
                ]
            },
            false,
        ),
        _ => return None,
    })
}
pub(super) fn list_element(kind: FingerBlockKind) -> Option<FingerBlockKind> {
    use FingerBlockKind as K;
    match kind {
        K::RepresentationList => Some(K::Representation),
        K::SegmentationList => Some(K::Segmentation),
        K::SegmentList => Some(K::Segment),
        K::AnnotationList => Some(K::Annotation),
        K::CoordinateList => Some(K::Coordinates2D),
        _ => None,
    }
}
