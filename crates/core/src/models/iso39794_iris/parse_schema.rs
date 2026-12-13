// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{IrisCodeDomain, IrisFieldName};
use crate::models::iso39794_common::BlockKind;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrisBlockKind {
    Data,
    Representation,
    CaptureDevice,
    Localisation,
    RollAngle,
    RangeOrError,
    RepresentationList,
    Enumeration(IrisCodeDomain),
}
#[derive(Clone, Copy)]
pub(super) enum Rule {
    Unsigned(u32, u32),
    Code(IrisCodeDomain),
    Common(BlockKind),
    Block(IrisBlockKind),
    List,
    Image,
    Range,
}
impl Rule {
    pub fn constructed(self) -> bool {
        match self {
            Self::Unsigned(..) | Self::Image => false,
            Self::Code(d) => d.is_choice(),
            _ => true,
        }
    }
}
pub(super) struct Spec {
    pub name: IrisFieldName,
    pub rule: Rule,
    pub required: bool,
}
impl Spec {
    const fn new(name: IrisFieldName, rule: Rule, required: bool) -> Self {
        Self {
            name,
            rule,
            required,
        }
    }
}
// ISO/IEC 39794-6:2021 Annex A.1 defines exact ordered IMPLICIT fields.
// Tagged CHOICE values remain EXPLICIT under X.680 31.2.7(c).
pub(super) fn sequence(kind: IrisBlockKind) -> Option<(&'static [Spec], bool)> {
    use BlockKind as C;
    use IrisBlockKind as K;
    use IrisCodeDomain as D;
    use IrisFieldName as N;
    use Rule::{Block, Code, Common, Image, List, Range, Unsigned};
    Some(match kind {
        K::Data => (
            const {
                &[
                    Spec::new(N::Version, Common(C::Version), true),
                    Spec::new(N::Representations, List, true),
                ]
            },
            true,
        ),
        K::Representation => (
            const {
                &[
                    Spec::new(N::EyeLabel, Code(D::EyeLabel), true),
                    Spec::new(N::ImageKind, Code(D::ImageKind), true),
                    Spec::new(N::BitDepth, Unsigned(8, 24), true),
                    Spec::new(N::ImageFormat, Code(D::ImageFormat), true),
                    Spec::new(N::Horizontal, Code(D::Horizontal), true),
                    Spec::new(N::Vertical, Code(D::Vertical), true),
                    Spec::new(N::CompressionHistory, Code(D::CompressionHistory), true),
                    Spec::new(N::CaptureDate, Common(C::DateTime), true),
                    Spec::new(N::ImageBytes, Image, true),
                    Spec::new(N::Range, Range, false),
                    Spec::new(N::CaptureDevice, Block(K::CaptureDevice), false),
                    Spec::new(N::Quality, Common(C::QualityList), false),
                    Spec::new(N::RollAngle, Block(K::RollAngle), false),
                    Spec::new(N::Localisation, Block(K::Localisation), false),
                    Spec::new(N::Pad, Common(C::PadData), false),
                ]
            },
            true,
        ),
        K::CaptureDevice => (
            const {
                &[
                    Spec::new(N::Model, Common(C::Registry), false),
                    Spec::new(N::Technology, Code(D::CaptureTechnology), false),
                    Spec::new(N::Certifications, Common(C::RegistryList), false),
                ]
            },
            true,
        ),
        K::RollAngle => (
            const {
                &[
                    Spec::new(N::Angle, Unsigned(0, 65534), true),
                    Spec::new(N::Uncertainty, Unsigned(0, 65534), false),
                ]
            },
            false,
        ),
        K::Localisation => (
            const {
                &[
                    Spec::new(N::XSmallest, Unsigned(1, 65535), false),
                    Spec::new(N::XLargest, Unsigned(1, 65535), false),
                    Spec::new(N::YSmallest, Unsigned(1, 65535), false),
                    Spec::new(N::YLargest, Unsigned(1, 65535), false),
                    Spec::new(N::DiameterSmallest, Unsigned(1, 65535), false),
                    Spec::new(N::DiameterLargest, Unsigned(1, 65535), false),
                ]
            },
            false,
        ),
        _ => return None,
    })
}
