// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::CmsErrorReason as Reason;
use crate::parsing::asn1::{DerValue, Tag, TagClass, TagForm};
use crate::parsing::ber_tlv::parse_tlv_prefix;
pub(crate) fn tag(value: DerValue<'_>, number: u32, constructed: bool) -> bool {
    value.tag().class() == TagClass::Universal
        && value.tag().number() == number
        && value.tag().form()
            == if constructed {
                TagForm::Constructed
            } else {
                TagForm::Primitive
            }
}
pub(crate) fn sequence(value: DerValue<'_>) -> Result<Vec<DerValue<'_>>, Reason> {
    value.sequence().map_err(|_| Reason::Structure)
}
pub(crate) fn children(raw: &[u8], limit: usize) -> Result<Vec<DerValue<'_>>, Reason> {
    let mut values = Vec::new();
    let mut offset = 0_usize;
    while offset < raw.len() {
        if values.len() >= limit {
            return Err(Reason::Size);
        }
        let (_, length) = parse_tlv_prefix(&raw[offset..]).map_err(|_| Reason::Der)?;
        let end = offset.checked_add(length).ok_or(Reason::Arithmetic)?;
        values.try_reserve(1).map_err(|_| Reason::Allocation)?;
        values.push(DerValue::parse(&raw[offset..end]).map_err(|_| Reason::Der)?);
        offset = end;
    }
    Ok(values)
}
pub(crate) fn set(value: DerValue<'_>, limit: usize) -> Result<Vec<DerValue<'_>>, Reason> {
    if !tag(value, 17, true) {
        return Err(Reason::Structure);
    }
    children(value.contents(), limit)
}
pub(crate) fn oid(value: DerValue<'_>) -> Result<&[u8], Reason> {
    if !tag(value, 6, false) || value.contents().len() > 64 {
        return Err(Reason::Structure);
    }
    Ok(value.contents())
}
pub(crate) fn octets(value: DerValue<'_>) -> Result<&[u8], Reason> {
    value
        .expect_tag(Tag::OCTET_STRING)
        .map_err(|_| Reason::Structure)
        .map(DerValue::contents)
}
pub(crate) fn integer(value: DerValue<'_>) -> Result<u32, Reason> {
    let number = value
        .integer()
        .and_then(|v| v.to_i64())
        .map_err(|_| Reason::Structure)?;
    u32::try_from(number).map_err(|_| Reason::Structure)
}
pub(crate) fn is_context(value: DerValue<'_>, number: u32, constructed: bool) -> bool {
    value.tag().class() == TagClass::ContextSpecific
        && value.tag().number() == number
        && value.tag().form()
            == if constructed {
                TagForm::Constructed
            } else {
                TagForm::Primitive
            }
}
pub(crate) fn explicit(value: DerValue<'_>, number: u32) -> Result<DerValue<'_>, Reason> {
    if !is_context(value, number, true) {
        return Err(Reason::Structure);
    }
    DerValue::parse(value.contents()).map_err(|_| Reason::Der)
}
pub(crate) fn ordered(values: &[DerValue<'_>]) -> bool {
    values.windows(2).all(|v| v[0].encoded() <= v[1].encoded())
}
pub(crate) fn algorithm(value: DerValue<'_>) -> Result<(&[u8], Option<DerValue<'_>>), Reason> {
    let fields = sequence(value)?;
    if !(1..=2).contains(&fields.len()) {
        return Err(Reason::Parameters);
    }
    Ok((oid(fields[0])?, fields.get(1).copied()))
}
pub(crate) fn absent_or_null(parameters: Option<DerValue<'_>>) -> Result<(), Reason> {
    if parameters.is_some_and(|v| !tag(v, 5, false) || !v.contents().is_empty()) {
        return Err(Reason::Parameters);
    }
    Ok(())
}
