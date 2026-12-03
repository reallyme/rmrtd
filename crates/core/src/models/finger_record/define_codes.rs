// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::dg::biometric::{BiometricKind, BiometricSubtype};
use crate::errors::FingerErrorReason as R;

// Public format vocabulary; these values alone do not identify a holder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FingerCompression {
    Raw = 0,
    Packed = 1,
    Wsq = 2,
    Jpeg = 3,
    Jpeg2000 = 4,
    Png = 5,
}
impl TryFrom<u8> for FingerCompression {
    type Error = R;
    fn try_from(value: u8) -> Result<Self, R> {
        match value {
            0 => Ok(Self::Raw),
            1 => Ok(Self::Packed),
            2 => Ok(Self::Wsq),
            3 => Ok(Self::Jpeg),
            4 => Ok(Self::Jpeg2000),
            5 => Ok(Self::Png),
            _ => Err(R::Compression),
        }
    }
}
impl FingerCompression {
    pub fn code(self) -> u8 {
        match self {
            Self::Raw => 0,
            Self::Packed => 1,
            Self::Wsq => 2,
            Self::Jpeg => 3,
            Self::Jpeg2000 => 4,
            Self::Png => 5,
        }
    }
    pub fn mime_type(self) -> &'static str {
        match self {
            Self::Raw | Self::Packed => "image/raw",
            Self::Wsq => "image/x-wsq",
            Self::Jpeg => "image/jpeg",
            Self::Jpeg2000 => "image/jp2",
            Self::Png => "image/png",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScaleUnits {
    PixelsPerInch,
    PixelsPerCentimetre,
}
impl TryFrom<u8> for ScaleUnits {
    type Error = R;
    fn try_from(value: u8) -> Result<Self, R> {
        match value {
            1 => Ok(Self::PixelsPerInch),
            2 => Ok(Self::PixelsPerCentimetre),
            _ => Err(R::ScaleUnits),
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FingerQuality {
    Score(u8),
    NotComputed,
    ComputationFailed,
}
impl TryFrom<u8> for FingerQuality {
    type Error = R;
    fn try_from(value: u8) -> Result<Self, R> {
        match value {
            0..=100 => Ok(Self::Score(value)),
            254 => Ok(Self::NotComputed),
            255 => Ok(Self::ComputationFailed),
            _ => Err(R::Quality),
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FingerImpression {
    LivePlain,
    LiveRolled,
    NonLivePlain,
    NonLiveRolled,
    Latent,
    Swipe,
    Contactless,
}
impl TryFrom<u8> for FingerImpression {
    type Error = R;
    fn try_from(value: u8) -> Result<Self, R> {
        match value {
            0 => Ok(Self::LivePlain),
            1 => Ok(Self::LiveRolled),
            2 => Ok(Self::NonLivePlain),
            3 => Ok(Self::NonLiveRolled),
            7 => Ok(Self::Latent),
            8 => Ok(Self::Swipe),
            9 => Ok(Self::Contactless),
            _ => Err(R::Impression),
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FingerPositionCode(u8);
impl TryFrom<u8> for FingerPositionCode {
    type Error = R;
    fn try_from(value: u8) -> Result<Self, R> {
        if matches!(value,0..=10|13..=15|20..=36) {
            Ok(Self(value))
        } else {
            Err(R::Position)
        }
    }
}
impl FingerPositionCode {
    pub fn code(self) -> u8 {
        self.0
    }
    pub fn is_individual_finger(self) -> bool {
        self.0 <= 10
    }
    /// ICAO 9303-10 table 49: side and individual digit are separate selectors.
    pub fn cbeff_code(self) -> u8 {
        match self.0 {
            1 => 5,
            2 => 9,
            3 => 13,
            4 => 17,
            5 => 21,
            6 => 6,
            7 => 10,
            8 => 14,
            9 => 18,
            10 => 22,
            13 | 21 | 22 | 25 | 26 | 29 | 31 | 32 | 33 => 1,
            14 | 23 | 24 | 27 | 28 | 30 | 34 | 35 | 36 => 2,
            15 => 4,
            _ => 0,
        }
    }
    pub fn subtype(self) -> Result<BiometricSubtype, R> {
        BiometricSubtype::from_byte(BiometricKind::Finger, self.cbeff_code())
            .map_err(|_| R::Subtype)
    }
}
