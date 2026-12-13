// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    MAX_COMMON_BYTES, MAX_COMMON_DEPTH, MAX_COMMON_FIELD_BYTES, MAX_COMMON_ITEMS,
    MAX_COMMON_OCTET_BYTES, MAX_COMMON_TOTAL_ITEMS,
};
use crate::errors::CommonBiometricErrorReason as R;
use crate::memory::SensitiveBytes;
use crate::parsing::ber_tlv::validate_nested_tlv_der_strict;
use der_core::{AnyRef, Class, Decode, Encode, EncodingRules, Header, Reader, SliceReader, Tag};
use zeroize::Zeroizing;

// Internal copies contain borrowed locations and public tag identifiers only.
#[derive(Clone, Copy)]
pub(in crate::models) struct Field<'a> {
    pub raw: &'a [u8],
    pub body: &'a [u8],
    pub tag: Tag,
}
impl<'a> Field<'a> {
    pub fn context(self) -> Result<u32, R> {
        if self.tag.class() != Class::ContextSpecific {
            return Err(R::Tag);
        }
        Ok(self.tag.number().value())
    }
    pub fn form(self, constructed: bool) -> Result<Self, R> {
        if self.tag.is_constructed() != constructed {
            return Err(R::Tag);
        }
        Ok(self)
    }
}
pub struct UnknownField<'a> {
    field: Field<'a>,
}
impl<'a> UnknownField<'a> {
    pub fn encoded(&self) -> &'a [u8] {
        self.field.raw
    }
    pub fn tag_number(&self) -> u32 {
        self.field.tag.number().value()
    }
    pub fn is_context_specific(&self) -> bool {
        self.field.tag.class() == Class::ContextSpecific
    }
}
impl std::fmt::Debug for UnknownField<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UnknownField([REDACTED])")
    }
}
pub(in crate::models) struct Budget {
    items: usize,
    octets: usize,
}
impl Budget {
    pub fn new() -> Self {
        Self {
            items: MAX_COMMON_TOTAL_ITEMS,
            octets: MAX_COMMON_OCTET_BYTES,
        }
    }
    pub fn item(&mut self) -> Result<(), R> {
        self.items = self.items.checked_sub(1).ok_or(R::ListLimit)?;
        Ok(())
    }
    pub fn octets(&mut self, bytes: &[u8]) -> Result<(), R> {
        if bytes.len() > MAX_COMMON_FIELD_BYTES {
            return Err(R::OctetLimit);
        }
        self.octets = self.octets.checked_sub(bytes.len()).ok_or(R::OctetLimit)?;
        Ok(())
    }
    pub fn unknown<'a>(&mut self, field: Field<'a>) -> Result<UnknownField<'a>, R> {
        self.item()?;
        self.octets(field.raw)?;
        Ok(UnknownField { field })
    }
}
pub(in crate::models) fn preflight(raw: &[u8]) -> Result<(), R> {
    if raw.len() > MAX_COMMON_BYTES {
        return Err(R::TooLarge);
    }
    validate_nested_tlv_der_strict(raw, MAX_COMMON_DEPTH).map_err(|_| R::Der)
}
fn next<'a>(reader: &mut SliceReader<'a>, input: &'a [u8]) -> Result<Field<'a>, R> {
    let start = usize::try_from(reader.position()).map_err(|_| R::Arithmetic)?;
    let header = Header::decode(reader).map_err(|_| R::Der)?;
    if header.is_constructed() != header.tag().is_constructed() {
        return Err(R::Der);
    }
    let body = reader.read_slice(header.length()).map_err(|_| R::Der)?;
    let end = usize::try_from(reader.position()).map_err(|_| R::Arithmetic)?;
    Ok(Field {
        raw: input.get(start..end).ok_or(R::Der)?,
        body,
        tag: header.tag(),
    })
}
pub(in crate::models) fn exact(raw: &[u8]) -> Result<Field<'_>, R> {
    let mut reader =
        SliceReader::new_with_encoding_rules(raw, EncodingRules::Der).map_err(|_| R::Der)?;
    let field = next(&mut reader, raw)?;
    reader.finish().map_err(|_| R::Der)?;
    Ok(field)
}
pub(in crate::models) fn children(field: Field<'_>) -> Result<Vec<Field<'_>>, R> {
    children_limited(field, MAX_COMMON_ITEMS)
}
pub(in crate::models) fn children_limited(
    field: Field<'_>,
    maximum: usize,
) -> Result<Vec<Field<'_>>, R> {
    field.form(true)?;
    let mut reader =
        SliceReader::new_with_encoding_rules(field.body, EncodingRules::Der).map_err(|_| R::Der)?;
    let mut out = Vec::new();
    while !reader.is_finished() {
        if out.len() >= maximum {
            return Err(R::ListLimit);
        }
        out.try_reserve(1).map_err(|_| R::Allocation)?;
        out.push(next(&mut reader, field.body)?);
    }
    reader.finish().map_err(|_| R::Der)?;
    Ok(out)
}
pub(in crate::models) struct Fields<'a> {
    pub known: Vec<Field<'a>>,
    pub unknown: Vec<UnknownField<'a>>,
}
impl<'a> Fields<'a> {
    // The ISO/IEC 39794-1 common module declares ordered SEQUENCE roots and
    // explicit extension markers. Preserve future additions only after the
    // root components; duplicate tags cannot silently replace received claims.
    pub fn parse(
        field: Field<'a>,
        forms: &[bool],
        extensible: bool,
        budget: &mut Budget,
    ) -> Result<Self, R> {
        let values = children(field)?;
        let mut known = Vec::new();
        let mut unknown = Vec::new();
        let mut previous = None;
        let mut extended = false;
        for (index, value) in values.iter().copied().enumerate() {
            if values[..index]
                .iter()
                .any(|v| v.tag.class() == value.tag.class() && v.tag.number() == value.tag.number())
            {
                return Err(R::DuplicateField);
            }
            let number = value.context()?;
            let n = usize::try_from(number).map_err(|_| R::Tag)?;
            if let Some(form) = forms.get(n) {
                if extended || previous.is_some_and(|v| number <= v) {
                    return Err(R::FieldOrder);
                }
                value.form(*form)?;
                previous = Some(number);
                known.try_reserve(1).map_err(|_| R::Allocation)?;
                known.push(value);
            } else {
                if !extensible {
                    return Err(R::UnknownField);
                }
                extended = true;
                unknown.try_reserve(1).map_err(|_| R::Allocation)?;
                unknown.push(budget.unknown(value)?);
            }
        }
        Ok(Self { known, unknown })
    }
    pub fn get(&self, n: u32) -> Option<Field<'a>> {
        self.known
            .iter()
            .copied()
            .find(|v| v.tag.number().value() == n)
    }
    pub fn required(&self, n: u32) -> Result<Field<'a>, R> {
        self.get(n).ok_or(R::MissingField)
    }
}
pub(in crate::models) fn number(field: Field<'_>) -> Result<u32, R> {
    field.form(false)?;
    // X.690 8.4 uses INTEGER contents rules for ENUMERATED as well. The shared
    // DER foundation validates canonical signed encoding before domain constraints.
    let integer = AnyRef::new(Tag::Integer, field.body)
        .and_then(|v| v.decode_as::<der_core::asn1::UintRef<'_>>())
        .map_err(|_| R::Integer)?;
    if integer.as_bytes().len() > 4 {
        return Err(R::Range);
    }
    integer.as_bytes().iter().try_fold(0u32, |n, b| {
        n.checked_mul(256)
            .and_then(|v| v.checked_add(u32::from(*b)))
            .ok_or(R::Arithmetic)
    })
}
pub(in crate::models) fn range(field: Field<'_>, minimum: u32, maximum: u32) -> Result<u32, R> {
    let n = number(field)?;
    if !(minimum..=maximum).contains(&n) {
        return Err(R::Range);
    }
    Ok(n)
}
pub(in crate::models) fn root_sequence(field: Field<'_>) -> Result<Field<'_>, R> {
    if field.tag != Tag::Sequence {
        return Err(R::Tag);
    }
    Ok(field)
}
pub(in crate::models) fn copy(raw: &[u8]) -> Result<SensitiveBytes, R> {
    let mut bytes = allocate(raw.len())?;
    bytes.extend_from_slice(raw);
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *bytes)))
}
fn allocate(n: usize) -> Result<Zeroizing<Vec<u8>>, R> {
    if n > MAX_COMMON_BYTES {
        return Err(R::TooLarge);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    bytes.try_reserve_exact(n).map_err(|_| R::Allocation)?;
    Ok(bytes)
}
pub(in crate::models) fn sequence(fields: &[&[u8]]) -> Result<SensitiveBytes, R> {
    encode_fields(Tag::Sequence, fields, MAX_COMMON_BYTES, MAX_COMMON_ITEMS)
}
pub(in crate::models) fn encode_fields(
    tag: Tag,
    fields: &[&[u8]],
    maximum_bytes: usize,
    maximum_items: usize,
) -> Result<SensitiveBytes, R> {
    if fields.len() > maximum_items {
        return Err(R::ListLimit);
    }
    let size = fields
        .iter()
        .try_fold(0usize, |n, v| n.checked_add(v.len()).ok_or(R::Arithmetic))?;
    let header = Header::new(
        tag,
        der_core::Length::try_from(size).map_err(|_| R::TooLarge)?,
    );
    let prefix =
        usize::try_from(header.encoded_len().map_err(|_| R::Der)?).map_err(|_| R::Arithmetic)?;
    let total = prefix.checked_add(size).ok_or(R::Arithmetic)?;
    if total > maximum_bytes {
        return Err(R::TooLarge);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    bytes.try_reserve_exact(total).map_err(|_| R::Allocation)?;
    bytes.resize(prefix, 0);
    header.encode_to_slice(&mut bytes).map_err(|_| R::Der)?;
    for field in fields {
        bytes.extend_from_slice(field);
    }
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *bytes)))
}

pub(in crate::models) fn declared_choice(
    code: u32,
    extension: bool,
    extras: &[&[u8]],
) -> Result<SensitiveBytes, R> {
    use der_core::TagNumber;
    let mut integer = Zeroizing::new([0u8; 8]);
    let encoded = code.encode_to_slice(&mut *integer).map_err(|_| R::Der)?;
    let value = AnyRef::from_der(encoded).map_err(|_| R::Der)?;
    let direct = AnyRef::new(
        Tag::ContextSpecific {
            constructed: false,
            number: TagNumber(0),
        },
        value.value(),
    )
    .map_err(|_| R::Der)?;
    let size =
        usize::try_from(direct.encoded_len().map_err(|_| R::Der)?).map_err(|_| R::Arithmetic)?;
    let mut direct_bytes = allocate(size)?;
    direct_bytes.resize(size, 0);
    direct
        .encode_to_slice(&mut direct_bytes)
        .map_err(|_| R::Der)?;
    if !extension {
        if !extras.is_empty() {
            return Err(R::Choice);
        }
        return Ok(SensitiveBytes::from_vec(std::mem::take(&mut *direct_bytes)));
    }
    if extras.len() >= MAX_COMMON_ITEMS {
        return Err(R::ListLimit);
    }
    let mut body_size = size;
    for extra in extras {
        exact(extra)?;
        body_size = body_size.checked_add(extra.len()).ok_or(R::Arithmetic)?;
    }
    let header = Header::new(
        Tag::ContextSpecific {
            constructed: true,
            number: TagNumber(1),
        },
        der_core::Length::try_from(body_size).map_err(|_| R::TooLarge)?,
    );
    let prefix =
        usize::try_from(header.encoded_len().map_err(|_| R::Der)?).map_err(|_| R::Arithmetic)?;
    let mut raw = allocate(prefix.checked_add(body_size).ok_or(R::Arithmetic)?)?;
    raw.resize(prefix, 0);
    header.encode_to_slice(&mut raw).map_err(|_| R::Der)?;
    raw.extend_from_slice(&direct_bytes);
    for extra in extras {
        raw.extend_from_slice(extra);
    }
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *raw)))
}
