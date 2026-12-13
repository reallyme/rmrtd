// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::error::fail;
use super::{Asn1Error, Asn1ErrorReason, Tag, TagForm};
use crate::errors::BerTlvErrorReason;
use crate::parsing::ber_tlv::{
    MAX_TLV_CHILDREN, MAX_TLV_NESTING_DEPTH, decode_tag_prefix, parse_tlv_exact, parse_tlv_prefix,
    validate_der_with_child_limit,
};

pub const MAX_INTEGER_BYTES: usize = 512;
#[derive(Clone, Copy)]
pub struct DerValue<'a> {
    encoded: &'a [u8],
    contents: &'a [u8],
    tag: Tag,
}
impl<'a> DerValue<'a> {
    /// Check exact DER framing and common primitive canonicality. Full schema,
    /// SET ordering, time and string constraints remain with the schema decoder.
    pub fn parse(encoded: &'a [u8]) -> Result<Self, Asn1Error> {
        Self::parse_with_child_limit(encoded, MAX_TLV_CHILDREN)
    }
    pub(crate) fn parse_with_child_limit(
        encoded: &'a [u8],
        max_children: usize,
    ) -> Result<Self, Asn1Error> {
        validate_der_with_child_limit(encoded, MAX_TLV_NESTING_DEPTH, max_children)?;
        Self::from_validated_encoding(encoded)
    }
    fn from_validated_encoding(encoded: &'a [u8]) -> Result<Self, Asn1Error> {
        let tlv = parse_tlv_exact(encoded)?;
        let (_, width) = decode_tag_prefix(encoded)?;
        Ok(Self {
            encoded,
            contents: tlv.value,
            tag: Tag::from_identifier(&encoded[..width])?,
        })
    }
    pub fn tag(self) -> Tag {
        self.tag
    }
    pub fn encoded(self) -> &'a [u8] {
        self.encoded
    }
    pub fn contents(self) -> &'a [u8] {
        self.contents
    }
    pub fn expect_tag(self, expected: Tag) -> Result<Self, Asn1Error> {
        if self.tag != expected {
            return Err(Asn1Error(Asn1ErrorReason::TagMismatch));
        }
        Ok(self)
    }
    /// Schemas select EXPLICIT tagging; a constructed bit alone does not establish it.
    pub fn explicit(self, expected: Tag) -> Result<Self, Asn1Error> {
        if expected.class() == super::TagClass::Universal {
            return Err(Asn1Error(Asn1ErrorReason::InvalidPolicy));
        }
        self.expect_tag(expected)?;
        if expected.form() != TagForm::Constructed {
            return Err(Asn1Error(Asn1ErrorReason::TagMismatch));
        }
        Self::from_validated_encoding(self.contents)
    }
    pub fn sequence(self) -> Result<Vec<Self>, Asn1Error> {
        self.sequence_with_child_limit(MAX_TLV_CHILDREN)
    }
    pub(crate) fn sequence_with_child_limit(
        self,
        max_children: usize,
    ) -> Result<Vec<Self>, Asn1Error> {
        self.expect_tag(Tag::SEQUENCE)?;
        let mut values = Vec::new();
        let mut offset = 0_usize;
        while offset < self.contents.len() {
            if values.len() >= max_children {
                return Err(fail(BerTlvErrorReason::TooManyChildren));
            }
            let (_, length) = parse_tlv_prefix(&self.contents[offset..])?;
            let end = offset
                .checked_add(length)
                .ok_or(fail(BerTlvErrorReason::ArithmeticOverflow))?;
            values
                .try_reserve(1)
                .map_err(|_| fail(BerTlvErrorReason::AllocationFailed))?;
            // The parent was validated recursively before any child view was
            // constructed. Preserve its schema-specific breadth for descendants.
            values.push(Self::from_validated_encoding(&self.contents[offset..end])?);
            offset = end;
        }
        Ok(values)
    }
    pub fn is_sequence_of_sequences(self) -> Result<bool, Asn1Error> {
        if self.tag != Tag::SEQUENCE {
            return Ok(false);
        }
        Ok(self
            .sequence()?
            .iter()
            .all(|value| value.tag == Tag::SEQUENCE))
    }
    pub fn integer(self) -> Result<SignedInteger<'a>, Asn1Error> {
        SignedInteger::from_contents(self.expect_tag(Tag::INTEGER)?.contents)
    }
    pub fn octet_integer(self) -> Result<SignedInteger<'a>, Asn1Error> {
        SignedInteger::from_contents(self.expect_tag(Tag::OCTET_STRING)?.contents)
    }
}
impl std::fmt::Debug for DerValue<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DerValue([REDACTED])")
    }
}

#[derive(Clone, Copy)]
pub struct SignedInteger<'a> {
    contents: &'a [u8],
}
impl<'a> SignedInteger<'a> {
    pub fn from_contents(contents: &'a [u8]) -> Result<Self, Asn1Error> {
        if contents.is_empty() {
            return Err(fail(BerTlvErrorReason::InvalidInteger));
        }
        if contents.len() > MAX_INTEGER_BYTES {
            return Err(Asn1Error(Asn1ErrorReason::IntegerRange));
        }
        // X.690 8.3.2: retain sign-preserving octets, reject redundant sign extension.
        if let [first, second, ..] = contents
            && ((*first == 0 && second & 128 == 0) || (*first == 255 && second & 128 != 0))
        {
            return Err(fail(BerTlvErrorReason::InvalidInteger));
        }
        Ok(Self { contents })
    }
    pub fn contents(self) -> &'a [u8] {
        self.contents
    }
    pub fn to_i32(self) -> Result<i32, Asn1Error> {
        i32::try_from(self.to_i64()?).map_err(|_| Asn1Error(Asn1ErrorReason::IntegerRange))
    }
    pub fn to_i64(self) -> Result<i64, Asn1Error> {
        if self.contents.len() > 8 {
            return Err(Asn1Error(Asn1ErrorReason::IntegerRange));
        }
        let mut bytes =
            zeroize::Zeroizing::new([if self.contents[0] & 128 == 0 { 0 } else { 255 }; 8]);
        let start = bytes
            .len()
            .checked_sub(self.contents.len())
            .ok_or(Asn1Error(Asn1ErrorReason::IntegerRange))?;
        bytes[start..].copy_from_slice(self.contents);
        Ok(i64::from_be_bytes(*bytes))
    }
}
impl std::fmt::Debug for SignedInteger<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SignedInteger([REDACTED])")
    }
}
