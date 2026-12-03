// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    BiometricEncoding, BiometricFormat, BiometricKind, HEADER_TAG, MAX_BIOMETRIC_BLOCK_BYTES,
    MAX_BIOMETRIC_CONTAINER_BYTES, StandardBiometricHeaderView, TEMPLATE_TAG,
};
use crate::errors::{BiometricErrorReason as Reason, DataGroupValidationError};
use crate::memory::SensitiveBytes;
use crate::parsing::ber_tlv::{parse_tlv_exact, parse_tlv_prefix, validate_nested_tlv_der_strict};
use zeroize::ZeroizeOnDrop;
const MAX_BDB_DER_DEPTH: usize = 16;
const MAX_PROTECTED_OBJECTS: usize = 4;
pub struct BiometricTemplateView<'a> {
    raw: &'a [u8],
    header: StandardBiometricHeaderView<'a>,
    encoding: BiometricEncoding,
    wire: &'a [u8],
    data: &'a [u8],
}
impl<'a> BiometricTemplateView<'a> {
    pub fn parse(raw: &'a [u8], kind: BiometricKind) -> Result<Self, DataGroupValidationError> {
        if raw.len() > MAX_BIOMETRIC_CONTAINER_BYTES {
            return Err(Reason::ContainerTooLarge.into());
        }
        let root = parse_tlv_exact(raw)?;
        if root.tag != TEMPLATE_TAG {
            return Err(Reason::Structure.into());
        }
        let (header, width) = parse_tlv_prefix(root.value)?;
        if header.tag == 0x7d {
            // An SMT is security evidence even when it contains plain values.
            // This parser has no authenticated protected-template capability.
            if width != root.value.len() {
                return Err(Reason::ProtectedStructure.into());
            }
            protected(header.value)?;
            return Err(Reason::ProtectedTemplate.into());
        }
        // ICAO Doc 9303 Part 10 tables 44, 47 and 54 identify the patron
        // header as A1 for each LDS biometric information template.
        if header.tag != HEADER_TAG {
            return Err(Reason::HeaderTemplate.into());
        }
        let header = StandardBiometricHeaderView::parse(header.value, kind)?;
        let block = parse_tlv_exact(&root.value[width..])?;
        let encoding = BiometricEncoding::from_tag(block.tag)?;
        // ICAO Doc 9303 Part 10 4.5.6 maps the primitive and constructed
        // BDB tags to different formats. The patron header must agree.
        if encoding != header.format().encoding() {
            return Err(Reason::EncodingMismatch.into());
        }
        if block.value.len() > MAX_BIOMETRIC_BLOCK_BYTES {
            return Err(Reason::DataBlockTooLarge.into());
        }
        let data = if encoding == BiometricEncoding::Iso39794 {
            // ICAO ISO39794 eMRTD application profile (2023), section 2 tables 1–3:
            // 7F2E contains exactly A1, which contains the format's application DO.
            modern_application(block.value, header.format())?
        } else {
            block.value
        };
        if data.is_empty() {
            return Err(Reason::Structure.into());
        }
        Ok(Self {
            raw,
            header,
            encoding,
            wire: block.value,
            data,
        })
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn header(&self) -> &StandardBiometricHeaderView<'a> {
        &self.header
    }
    pub fn encoding(&self) -> BiometricEncoding {
        self.encoding
    }
    pub fn format(&self) -> BiometricFormat {
        self.header.format()
    }
    pub fn data(&self) -> &'a [u8] {
        self.data
    }
    pub fn wire_data(&self) -> &'a [u8] {
        self.wire
    }
    pub fn decode_with<D: BiometricDataBlockDecoder>(
        &self,
        index: u8,
        decoder: &D,
    ) -> Result<D::Output, Reason> {
        let decoded = decoder.decode(self, index)?;
        // A successful decoder must not hide an unconsumed record suffix.
        if decoded.consumed != self.data.len() {
            return Err(Reason::DecoderConsumption);
        }
        Ok(decoded.value)
    }
}
fn modern_application(
    raw: &[u8],
    format: BiometricFormat,
) -> Result<&[u8], DataGroupValidationError> {
    let wrapper = parse_tlv_exact(raw).map_err(|_| Reason::DataBlockWrapper)?;
    if wrapper.tag != HEADER_TAG {
        return Err(Reason::DataBlockWrapper.into());
    }
    let application = parse_tlv_exact(wrapper.value).map_err(|_| Reason::DataBlockWrapper)?;
    if Some(application.tag) != format.application_tag() {
        return Err(Reason::DataBlockWrapper.into());
    }
    validate_nested_tlv_der_strict(wrapper.value, MAX_BDB_DER_DEPTH)?;
    Ok(wrapper.value)
}

fn protected(mut value: &[u8]) -> Result<(), DataGroupValidationError> {
    let mut count = 0_usize;
    while !value.is_empty() {
        count = count.checked_add(1).ok_or(Reason::ArithmeticOverflow)?;
        if count > MAX_PROTECTED_OBJECTS {
            return Err(Reason::ProtectedStructure.into());
        }
        let (item, width) = parse_tlv_prefix(value)?;
        if !matches!(item.tag, 0x81 | 0x85 | 0x8e | 0x9e) || item.value.is_empty() {
            return Err(Reason::ProtectedStructure.into());
        }
        value = &value[width..];
    }
    if count == 0 {
        return Err(Reason::ProtectedStructure.into());
    }
    Ok(())
}
/// A decoder receives only one validated, bounded block. Its output owns erasure.
pub trait BiometricDataBlockDecoder {
    type Output: ZeroizeOnDrop;
    fn decode(
        &self,
        record: &BiometricTemplateView<'_>,
        index: u8,
    ) -> Result<DecodedBiometricBlock<Self::Output>, Reason>;
}
pub struct DecodedBiometricBlock<T: ZeroizeOnDrop> {
    value: T,
    consumed: usize,
}
impl<T: ZeroizeOnDrop> DecodedBiometricBlock<T> {
    pub fn new(value: T, consumed: usize) -> Self {
        Self { value, consumed }
    }
}
/// Encoders supply complete format-specific data, including the application DO
/// for ISO39794. Container construction adds and validates the required wrapper.
pub trait BiometricDataBlockEncoder<T: ?Sized> {
    fn format(&self) -> BiometricFormat;
    fn encode(&self, value: &T) -> Result<SensitiveBytes, Reason>;
}
impl std::fmt::Debug for BiometricTemplateView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BiometricTemplateView([REDACTED])")
    }
}
