// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::error::fail;
use super::{Asn1Error, Asn1ErrorReason, DerValue, SignedInteger, Tag, TagClass, TagForm};
use crate::errors::BerTlvErrorReason;
use crate::memory::SensitiveBytes;
use crate::parsing::ber_tlv::{MAX_TLV_CHILDREN, MAX_TLV_INPUT_LENGTH};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaggingMode {
    Explicit,
    Implicit,
}

pub fn encode_value(tag: Tag, contents: &[u8]) -> Result<SensitiveBytes, Asn1Error> {
    let identifier = tag.identifier()?;
    let output = crate::parsing::encoding::encode_frame(&identifier, contents)?;
    DerValue::parse(&output)?;
    Ok(output)
}

pub fn encode_boolean(value: bool) -> Result<SensitiveBytes, Asn1Error> {
    encode_value(Tag::BOOLEAN, &[if value { 255 } else { 0 }])
}
pub fn encode_octet_boolean(value: bool) -> Result<SensitiveBytes, Asn1Error> {
    encode_value(Tag::OCTET_STRING, &[if value { 255 } else { 0 }])
}
pub fn encode_integer(value: i64) -> Result<SensitiveBytes, Asn1Error> {
    machine_integer(value, Tag::INTEGER)
}
pub fn encode_octet_integer(value: i64) -> Result<SensitiveBytes, Asn1Error> {
    machine_integer(value, Tag::OCTET_STRING)
}
fn machine_integer(value: i64, tag: Tag) -> Result<SensitiveBytes, Asn1Error> {
    let bytes = Zeroizing::new(value.to_be_bytes());
    let mut contents = bytes.as_slice();
    while let [first, second, ..] = contents {
        if !((*first == 0 && second & 128 == 0) || (*first == 255 && second & 128 != 0)) {
            break;
        }
        contents = &contents[1..];
    }
    encode_value(tag, contents)
}
impl SignedInteger<'_> {
    pub fn encode_integer(self) -> Result<SensitiveBytes, Asn1Error> {
        encode_value(Tag::INTEGER, self.contents())
    }
    pub fn encode_octet_integer(self) -> Result<SensitiveBytes, Asn1Error> {
        encode_value(Tag::OCTET_STRING, self.contents())
    }
}
pub fn encode_sequence(values: &[DerValue<'_>]) -> Result<SensitiveBytes, Asn1Error> {
    if values.len() > MAX_TLV_CHILDREN {
        return Err(fail(BerTlvErrorReason::TooManyChildren));
    }
    let length = values.iter().try_fold(0_usize, |total, value| {
        total
            .checked_add(value.encoded().len())
            .ok_or(fail(BerTlvErrorReason::ArithmeticOverflow))
    })?;
    if length > MAX_TLV_INPUT_LENGTH {
        return Err(fail(BerTlvErrorReason::InputTooLarge));
    }
    let mut contents = Zeroizing::new(Vec::new());
    contents
        .try_reserve_exact(length)
        .map_err(|_| fail(BerTlvErrorReason::AllocationFailed))?;
    // X.690 8.10.2–8.10.3 preserves complete elements and their sequence order.
    for value in values {
        contents.extend_from_slice(value.encoded());
    }
    encode_value(Tag::SEQUENCE, &contents)
}
pub fn encode_tagged(
    tag: Tag,
    value: DerValue<'_>,
    mode: TaggingMode,
) -> Result<SensitiveBytes, Asn1Error> {
    if tag.class() == TagClass::Universal {
        return Err(Asn1Error(Asn1ErrorReason::InvalidPolicy));
    }
    // X.690 8.14.3–8.14.4: EXPLICIT encloses the entire base encoding;
    // IMPLICIT retains its form and contents while replacing the identifier.
    match mode {
        TaggingMode::Explicit if tag.form() == TagForm::Constructed => {
            encode_value(tag, value.encoded())
        }
        TaggingMode::Implicit if tag.form() == value.tag().form() => {
            encode_value(tag, value.contents())
        }
        _ => Err(Asn1Error(Asn1ErrorReason::TagMismatch)),
    }
}
