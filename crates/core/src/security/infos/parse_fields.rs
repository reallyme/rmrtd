// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::SecurityInfoErrorReason as Reason;
use crate::parsing::asn1::{DerValue, Tag, TagClass, TagForm};
pub(super) fn sequence(value: DerValue<'_>) -> Result<Vec<DerValue<'_>>, Reason> {
    value.sequence().map_err(|_| Reason::Structure)
}
pub(super) fn unsigned(value: DerValue<'_>) -> Result<u32, Reason> {
    let number = value
        .integer()
        .map_err(|_| Reason::Identifier)?
        .to_i64()
        .map_err(|_| Reason::Identifier)?;
    // Identifiers are bounded locally to the nonnegative signed-32-bit range,
    // preserving their distinction from a missing identifier in legacy adapters.
    let number = i32::try_from(number).map_err(|_| Reason::Identifier)?;
    u32::try_from(number).map_err(|_| Reason::Identifier)
}
pub(super) fn positive(value: DerValue<'_>) -> Result<&[u8], Reason> {
    let bytes = value.integer().map_err(|_| Reason::Domain)?.contents();
    if bytes[0] & 128 != 0 || bytes.iter().all(|b| *b == 0) {
        return Err(Reason::Domain);
    }
    Ok(if bytes[0] == 0 { &bytes[1..] } else { bytes })
}
pub(super) fn octets(value: DerValue<'_>) -> Result<&[u8], Reason> {
    value
        .expect_tag(Tag::OCTET_STRING)
        .map_err(|_| Reason::Structure)
        .map(DerValue::contents)
}
pub(super) fn oid(value: DerValue<'_>) -> Result<&[u8], Reason> {
    if value.tag().class() != TagClass::Universal
        || value.tag().number() != 6
        || value.tag().form() != TagForm::Primitive
        || value.contents().len() > 64
    {
        return Err(Reason::Structure);
    }
    Ok(value.contents())
}
pub(super) fn bit_string(value: DerValue<'_>) -> Result<&[u8], Reason> {
    if value.tag().class() != TagClass::Universal
        || value.tag().number() != 3
        || value.tag().form() != TagForm::Primitive
    {
        return Err(Reason::Structure);
    }
    Ok(value.contents())
}
