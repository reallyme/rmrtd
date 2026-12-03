// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::IrisErrorReason as R;
use std::num::NonZeroU16;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrisCoordinates {
    Rectilinear,
    Polar,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum IrisFormat {
    MonoRaw = 2,
    RgbRaw = 4,
    MonoJpeg = 6,
    RgbJpeg = 8,
    MonoJpegLs = 10,
    RgbJpegLs = 12,
    MonoJpeg2000 = 14,
    RgbJpeg2000 = 16,
}
impl TryFrom<u16> for IrisFormat {
    type Error = R;
    fn try_from(code: u16) -> Result<Self, R> {
        match code {
            2 => Ok(Self::MonoRaw),
            4 => Ok(Self::RgbRaw),
            6 => Ok(Self::MonoJpeg),
            8 => Ok(Self::RgbJpeg),
            10 => Ok(Self::MonoJpegLs),
            12 => Ok(Self::RgbJpegLs),
            14 => Ok(Self::MonoJpeg2000),
            16 => Ok(Self::RgbJpeg2000),
            _ => Err(R::Format),
        }
    }
}
impl IrisFormat {
    pub fn code(self) -> u16 {
        match self {
            Self::MonoRaw => 2,
            Self::RgbRaw => 4,
            Self::MonoJpeg => 6,
            Self::RgbJpeg => 8,
            Self::MonoJpegLs => 10,
            Self::RgbJpegLs => 12,
            Self::MonoJpeg2000 => 14,
            Self::RgbJpeg2000 => 16,
        }
    }
    pub fn components(self) -> u8 {
        match self {
            Self::MonoRaw | Self::MonoJpeg | Self::MonoJpegLs | Self::MonoJpeg2000 => 1,
            _ => 3,
        }
    }
    pub fn is_raw(self) -> bool {
        matches!(self, Self::MonoRaw | Self::RgbRaw)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrisOrientation {
    Unspecified,
    Base,
    Flipped,
}
impl TryFrom<u16> for IrisOrientation {
    type Error = R;
    fn try_from(value: u16) -> Result<Self, R> {
        match value {
            0 => Ok(Self::Unspecified),
            1 => Ok(Self::Base),
            2 => Ok(Self::Flipped),
            _ => Err(R::Properties),
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrisScan {
    Corrected,
    Progressive,
    InterlacedFrame,
    InterlacedField,
}
impl IrisScan {
    pub(super) fn from_bits(value: u16) -> Self {
        match value & 3 {
            0 => Self::Corrected,
            1 => Self::Progressive,
            2 => Self::InterlacedFrame,
            _ => Self::InterlacedField,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrisQuality {
    Score(u8),
    Unavailable,
    NotSupported,
    NotRecorded,
}
impl TryFrom<u8> for IrisQuality {
    type Error = R;
    fn try_from(value: u8) -> Result<Self, R> {
        // ISO/IEC 29109-6:2011 table 2 includes three non-score status values.
        match value {
            0..=100 => Ok(Self::Score(value)),
            253 => Ok(Self::Unavailable),
            254 => Ok(Self::NotSupported),
            255 => Ok(Self::NotRecorded),
            _ => Err(R::Quality),
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrisRotation {
    Unspecified,
    Encoded(i16),
}
impl IrisRotation {
    pub(super) fn from_bytes(raw: [u8; 2]) -> Self {
        if raw == [255, 255] {
            Self::Unspecified
        } else {
            Self::Encoded(i16::from_be_bytes(raw))
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrisUncertainty {
    Unspecified,
    Encoded(NonZeroU16),
}
impl IrisUncertainty {
    pub(super) fn from_bytes(raw: [u8; 2]) -> Result<Self, R> {
        let value = u16::from_be_bytes(raw);
        if value == u16::MAX {
            Ok(Self::Unspecified)
        } else {
            Ok(Self::Encoded(NonZeroU16::new(value).ok_or(R::Rotation)?))
        }
    }
}
