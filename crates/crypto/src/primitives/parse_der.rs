// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{MAX_INTEGER_BYTES, PrimitiveErrorReason as Reason};
use der_core::{AnyRef, Decode, Encode, EncodingRules, Header, Reader, SliceReader, Tag};
const MAX_ALGORITHM_OID_BYTES: usize = 128;
/// Borrow framing through codec's DER foundation; passport schemas select fields.
/// Explicit DER mode prevents dependency feature unification from enabling BER.
pub(super) fn read(raw: &[u8]) -> Result<(u8, &[u8], usize), Reason> {
    let tag = *raw.first().ok_or(Reason::Der)?;
    if tag & 31 == 31 {
        return Err(Reason::Der);
    }
    let mut reader =
        SliceReader::new_with_encoding_rules(raw, EncodingRules::Der).map_err(|_| Reason::Der)?;
    let header = Header::decode(&mut reader).map_err(|_| Reason::Der)?;
    if header.is_constructed() != header.tag().is_constructed() {
        return Err(Reason::Der);
    }
    let body = reader
        .read_slice(header.length())
        .map_err(|_| Reason::Der)?;
    let end = usize::try_from(reader.position()).map_err(|_| Reason::Arithmetic)?;
    Ok((tag, body, end))
}
pub(super) fn exact(raw: &[u8], tag: u8) -> Result<&[u8], Reason> {
    let (actual, body, end) = read(raw)?;
    if actual != tag || end != raw.len() {
        return Err(Reason::Der);
    }
    Ok(body)
}
pub(super) fn positive(raw: &[u8]) -> Result<&[u8], Reason> {
    if raw.len() > MAX_INTEGER_BYTES.checked_add(1).ok_or(Reason::Arithmetic)? {
        return Err(Reason::Integer);
    }
    let value = AnyRef::new(Tag::Integer, raw)
        .and_then(|value| value.decode_as::<der_core::asn1::UintRef<'_>>())
        .map_err(|_| Reason::Integer)?;
    let value = super::trim_leading_zeroes(value.as_bytes());
    if value.len() > MAX_INTEGER_BYTES {
        return Err(Reason::Size);
    }
    Ok(value)
}
pub(super) fn encode<T: Encode>(value: &T) -> Result<rmrtd_types::SensitiveBytes, Reason> {
    let length = usize::try_from(value.encoded_len().map_err(|_| Reason::Der)?)
        .map_err(|_| Reason::Arithmetic)?;
    let mut bytes = super::octets::buffer(length)?;
    bytes.resize(length, 0);
    value.encode_to_slice(&mut bytes).map_err(|_| Reason::Der)?;
    Ok(rmrtd_types::SensitiveBytes::from_vec(std::mem::take(
        &mut *bytes,
    )))
}
pub(super) fn frame(tag: u8, body: &[u8]) -> Result<rmrtd_types::SensitiveBytes, Reason> {
    let raw_tag = [tag];
    let mut reader = SliceReader::new_with_encoding_rules(&raw_tag, EncodingRules::Der)
        .map_err(|_| Reason::Der)?;
    let tag = Tag::decode(&mut reader).map_err(|_| Reason::Der)?;
    encode(&AnyRef::new(tag, body).map_err(|_| Reason::Der)?)
}
pub(super) fn oid(raw: &[u8]) -> Result<(), Reason> {
    // Local bound for algorithm identifiers, independent of codec's general OID profile.
    if raw.len() > MAX_ALGORITHM_OID_BYTES {
        return Err(Reason::Der);
    }
    let encoded = frame(6, raw)?;
    codec::der::decode_der(&encoded, codec::der::DerLimits::default(), |r| {
        r.read_object_identifier()?;
        Ok(())
    })
    .map_err(|_| Reason::Der)
}
pub(super) fn bit_string(raw: &[u8]) -> Result<(), Reason> {
    let encoded = frame(3, raw)?;
    codec::der::decode_der(&encoded, codec::der::DerLimits::default(), |r| {
        r.read_bit_string()?;
        Ok(())
    })
    .map_err(|_| Reason::Domain)
}
