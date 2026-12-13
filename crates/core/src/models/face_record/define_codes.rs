// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::FaceErrorReason as Reason;
use crate::models::{FaceImageColorSpace, FaceImageExpression, FaceImageSourceType};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaceSex {
    Unspecified,
    Male,
    Female,
    Unknown,
}
impl FaceSex {
    pub fn from_code(code: u8) -> Result<Self, Reason> {
        match code {
            0 => Ok(Self::Unspecified),
            1 => Ok(Self::Male),
            2 => Ok(Self::Female),
            255 => Ok(Self::Unknown),
            _ => Err(Reason::Sex),
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpressionCode {
    Standard(FaceImageExpression),
    Vendor(u16),
}
impl ExpressionCode {
    pub fn from_code(code: u16) -> Result<Self, Reason> {
        if let Some(value) = FaceImageExpression::from_code(code) {
            return Ok(Self::Standard(value));
        }
        if code >= 0x8000 {
            return Ok(Self::Vendor(code));
        }
        Err(Reason::Expression)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColourSpaceCode {
    Standard(FaceImageColorSpace),
    Vendor(u8),
}
impl ColourSpaceCode {
    pub fn from_code(code: u8) -> Result<Self, Reason> {
        if let Some(value) = FaceImageColorSpace::from_code(code) {
            return Ok(Self::Standard(value));
        }
        if code >= 128 {
            return Ok(Self::Vendor(code));
        }
        Err(Reason::ColourSpace)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceTypeCode {
    Standard(FaceImageSourceType),
    Vendor(u8),
}
impl SourceTypeCode {
    pub fn from_code(code: u8) -> Result<Self, Reason> {
        if let Some(value) = FaceImageSourceType::from_code(code) {
            return Ok(Self::Standard(value));
        }
        if code >= 128 {
            return Ok(Self::Vendor(code));
        }
        Err(Reason::SourceType)
    }
}
/// A validated bit set, not a single mutually exclusive property.
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct FaceProperties {
    bits: u32,
}
impl FaceProperties {
    const SPECIFIED: u32 = 1;
    const KNOWN: u32 = 0x7ff;
    pub fn from_bits(bits: u32) -> Result<Self, Reason> {
        // ISO/IEC 19794-5:2005, 5.5.6: bit zero qualifies every property and
        // reserved bits are zero. An unspecified mask cannot assert properties.
        if bits & !Self::KNOWN != 0 || bits != 0 && bits & Self::SPECIFIED == 0 {
            return Err(Reason::Properties);
        }
        Ok(Self { bits })
    }
    pub fn bits(&self) -> u32 {
        self.bits
    }
    pub fn specified(&self) -> bool {
        self.bits & Self::SPECIFIED != 0
    }
    pub fn contains(&self, property: crate::models::FaceImageFeatures) -> bool {
        self.bits & property.code() != 0
    }
}
impl std::fmt::Debug for FaceProperties {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FaceProperties([REDACTED])")
    }
}
