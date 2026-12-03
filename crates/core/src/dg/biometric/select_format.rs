// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::BiometricErrorReason as Reason;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BiometricKind {
    Face,
    Finger,
    Iris,
}
impl BiometricKind {
    pub fn data_group_tag(self) -> u32 {
        match self {
            Self::Face => 0x75,
            Self::Finger => 0x63,
            Self::Iris => 0x76,
        }
    }
    pub fn from_data_group_tag(tag: u32) -> Result<Self, Reason> {
        match tag {
            0x75 => Ok(Self::Face),
            0x63 => Ok(Self::Finger),
            0x76 => Ok(Self::Iris),
            _ => Err(Reason::DataGroup),
        }
    }
    pub fn biometric_type(self) -> u32 {
        match self {
            Self::Face => 2,
            Self::Finger => 8,
            Self::Iris => 16,
        }
    }
    pub(super) fn check_count(self, count: usize) -> Result<(), Reason> {
        // Part 10 table 45 limits face instances; the other LDS counters are
        // one-byte unsigned counts, including zero for unavailable features.
        if count > usize::from(super::MAX_BIOMETRIC_TEMPLATES)
            || self == Self::Face && !(1..=usize::from(super::MAX_FACE_TEMPLATES)).contains(&count)
        {
            return Err(Reason::CountRange);
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BiometricEncoding {
    Iso19794,
    Iso39794,
}
impl BiometricEncoding {
    pub fn tag(self) -> u32 {
        match self {
            Self::Iso19794 => 0x5f2e,
            Self::Iso39794 => 0x7f2e,
        }
    }
    pub fn from_tag(tag: u32) -> Result<Self, Reason> {
        match tag {
            0x5f2e => Ok(Self::Iso19794),
            0x7f2e => Ok(Self::Iso39794),
            _ => Err(Reason::DataBlockTag),
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BiometricFormat {
    Face19794,
    Finger19794,
    Iris19794,
    Iris19794Polar,
    Face39794,
    Finger39794,
    Iris39794,
}
impl BiometricFormat {
    pub fn from_identifiers(owner: u16, format: u16) -> Result<Self, Reason> {
        if owner != 0x0101 {
            return Err(Reason::UnsupportedFormat);
        }
        match format {
            7 => Ok(Self::Finger19794),
            8 => Ok(Self::Face19794),
            9 => Ok(Self::Iris19794),
            0x0b => Ok(Self::Iris19794Polar),
            0x28 => Ok(Self::Finger39794),
            0x2a => Ok(Self::Face39794),
            0x2c => Ok(Self::Iris39794),
            _ => Err(Reason::UnsupportedFormat),
        }
    }
    pub fn identifiers(self) -> (u16, u16) {
        (
            0x0101,
            match self {
                Self::Finger19794 => 7,
                Self::Face19794 => 8,
                Self::Iris19794 => 9,
                Self::Iris19794Polar => 0x0b,
                Self::Finger39794 => 0x28,
                Self::Face39794 => 0x2a,
                Self::Iris39794 => 0x2c,
            },
        )
    }
    pub fn kind(self) -> BiometricKind {
        match self {
            Self::Face19794 | Self::Face39794 => BiometricKind::Face,
            Self::Finger19794 | Self::Finger39794 => BiometricKind::Finger,
            Self::Iris19794 | Self::Iris19794Polar | Self::Iris39794 => BiometricKind::Iris,
        }
    }
    pub fn encoding(self) -> BiometricEncoding {
        match self {
            Self::Face19794 | Self::Finger19794 | Self::Iris19794 | Self::Iris19794Polar => {
                BiometricEncoding::Iso19794
            }
            _ => BiometricEncoding::Iso39794,
        }
    }
    pub fn application_tag(self) -> Option<u32> {
        match self {
            Self::Finger39794 => Some(0x64),
            Self::Face39794 => Some(0x65),
            Self::Iris39794 => Some(0x66),
            _ => None,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Unspecified,
    Right,
    Left,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FingerPosition {
    Unspecified,
    Thumb,
    Index,
    Middle,
    Ring,
    Little,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BiometricSubtype {
    Unspecified,
    Finger {
        side: Side,
        position: FingerPosition,
    },
    Iris(Side),
}
impl BiometricSubtype {
    pub fn from_byte(kind: BiometricKind, value: u8) -> Result<Self, Reason> {
        let side = match value & 3 {
            0 => Side::Unspecified,
            1 => Side::Right,
            2 => Side::Left,
            _ => return Err(Reason::BiometricSubtype),
        };
        match kind {
            BiometricKind::Face if value == 0 => Ok(Self::Unspecified),
            BiometricKind::Iris if value <= 2 => Ok(Self::Iris(side)),
            BiometricKind::Finger if value & 0xe0 == 0 => {
                let position = match value >> 2 {
                    0 => FingerPosition::Unspecified,
                    1 => FingerPosition::Thumb,
                    2 => FingerPosition::Index,
                    3 => FingerPosition::Middle,
                    4 => FingerPosition::Ring,
                    5 => FingerPosition::Little,
                    _ => return Err(Reason::BiometricSubtype),
                };
                Ok(Self::Finger { side, position })
            }
            _ => Err(Reason::BiometricSubtype),
        }
    }
}
