// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::LANDMARK_BYTES;
use crate::errors::FaceErrorReason as Reason;
use zeroize::Zeroizing;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandmarkKind {
    Mpeg4,
    Anthropometric2d,
    Anthropometric3d,
    Unrecognized(u8),
}
impl LandmarkKind {
    pub fn from_code(code: u8) -> Result<Self, Reason> {
        match code {
            1 => Ok(Self::Mpeg4),
            2 => Ok(Self::Anthropometric2d),
            3 => Ok(Self::Anthropometric3d),
            _ => Err(Reason::LandmarkType),
        }
    }
    pub fn code(self) -> u8 {
        match self {
            Self::Mpeg4 => 1,
            Self::Anthropometric2d => 2,
            Self::Anthropometric3d => 3,
            Self::Unrecognized(code) => code,
        }
    }
}
pub struct LandmarkView<'a> {
    raw: &'a [u8],
    kind: LandmarkKind,
}
impl<'a> LandmarkView<'a> {
    pub(super) fn read(raw: &'a [u8]) -> Result<Self, Reason> {
        if raw.len() != LANDMARK_BYTES {
            return Err(Reason::Truncated);
        }
        let kind = match raw[0] {
            1 => LandmarkKind::Mpeg4,
            2 => LandmarkKind::Anthropometric2d,
            3 => LandmarkKind::Anthropometric3d,
            code => LandmarkKind::Unrecognized(code),
        };
        Ok(Self { raw, kind })
    }

    pub fn parse(raw: &'a [u8]) -> Result<Self, Reason> {
        if raw.len() != LANDMARK_BYTES {
            return Err(Reason::Truncated);
        }
        let kind = LandmarkKind::from_code(raw[0])?;
        let major = raw[1] >> 4;
        let minor = raw[1] & 15;
        // ISO/IEC 19794-5:2005 5.6.2–5.6.5 define nibble-coded identifiers.
        // Only the selected registered landmark identifiers are interpreted.
        let registered = match kind {
            LandmarkKind::Mpeg4 => match major {
                2 | 3 => (1..=14).contains(&minor),
                4 => (1..=6).contains(&minor),
                5 | 6 | 12 => (1..=4).contains(&minor),
                7 => minor == 1,
                8 | 10 => (1..=10).contains(&minor),
                9 => (1..=15).contains(&minor),
                11 => (1..=6).contains(&minor),
                _ => false,
            },
            _ => match major {
                1 => matches!(minor,1..=3|5..=9),
                2 => matches!(minor,1..=7|9..=10),
                3 => (1..=12).contains(&minor),
                4 => (1..=4).contains(&minor),
                5 => matches!(minor,1..=4|6..=7|9..=14),
                6 => (1..=7).contains(&minor),
                7 => (1..=14).contains(&minor),
                8 => (1..=2).contains(&minor),
                _ => false,
            },
        };
        if !registered {
            return Err(Reason::LandmarkCode);
        }
        Ok(Self { raw, kind })
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn kind(&self) -> LandmarkKind {
        self.kind
    }
    pub fn code(&self) -> u8 {
        self.raw[1]
    }
    pub fn major_code(&self) -> u8 {
        self.raw[1] >> 4
    }
    pub fn minor_code(&self) -> u8 {
        self.raw[1] & 15
    }
    pub fn x(&self) -> u16 {
        u16::from_be_bytes([self.raw[2], self.raw[3]])
    }
    pub fn y(&self) -> u16 {
        u16::from_be_bytes([self.raw[4], self.raw[5]])
    }
    pub fn z(&self) -> Option<u16> {
        // ISO/IEC 19794-5:2005 Table 8 ignores the final two bytes for
        // 2D points. Preserve them for exact received-byte export in every case.
        if self.kind == LandmarkKind::Anthropometric3d {
            Some(u16::from_be_bytes([self.raw[6], self.raw[7]]))
        } else {
            None
        }
    }
    pub(super) fn check_position(&self, width: u16, height: u16) -> Result<(), Reason> {
        if self.kind != LandmarkKind::Anthropometric3d && (self.x() >= width || self.y() >= height)
        {
            return Err(Reason::LandmarkPosition);
        }
        Ok(())
    }
}
#[derive(Clone)]
pub struct Landmark {
    raw: Zeroizing<[u8; LANDMARK_BYTES]>,
}
impl Landmark {
    pub fn parse(raw: &[u8]) -> Result<Self, Reason> {
        LandmarkView::parse(raw)?;
        let mut protected = Zeroizing::new([0; LANDMARK_BYTES]);
        protected.copy_from_slice(raw);
        Ok(Self { raw: protected })
    }
    pub fn view(&self) -> Result<LandmarkView<'_>, Reason> {
        LandmarkView::parse(self.raw.as_slice())
    }
    pub fn raw(&self) -> &[u8] {
        self.raw.as_slice()
    }
}
impl zeroize::ZeroizeOnDrop for Landmark {}
impl std::fmt::Debug for Landmark {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Landmark([REDACTED])")
    }
}
impl std::fmt::Debug for LandmarkView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LandmarkView([REDACTED])")
    }
}
