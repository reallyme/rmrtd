// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::positions::Positions;
use crate::errors::{DataGroupValidationError, ValidationContext};
use crate::memory::{MrzDate6, SensitiveText};
use secrecy::SecretString;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

pub(super) fn raw_elements(raw: &[u8], p: &Positions) -> BTreeMap<String, SensitiveText> {
    let mut elements = BTreeMap::new();
    for (key, range) in [
        ("5F03", 0..2),
        ("5F28", 2..5),
        ("5A", p.number.clone()),
        ("5B", p.names.clone()),
        ("5F57", p.birth.clone()),
        ("59", p.expiry.clone()),
        ("5F2C", p.nationality.clone()),
    ] {
        insert(&mut elements, key, &raw[range]);
    }
    for (key, index) in [
        ("5F04", Some(p.number_digit)),
        ("5F05", Some(p.birth_digit)),
        ("5F06", Some(p.expiry_digit)),
        ("5F35", Some(p.sex)),
        ("5F02", p.personal_digit),
        ("5F07", p.composite),
    ] {
        if let Some(index) = index {
            insert(&mut elements, key, &raw[index..=index]);
        }
    }
    let mut optional = Zeroizing::new(Vec::with_capacity(26));
    optional.extend_from_slice(&raw[p.optional1.clone()]);
    optional.extend_from_slice(&raw[p.optional2.clone()]);
    insert(&mut elements, "53", &optional);
    insert(&mut elements, "5F1F", raw);
    elements
}
fn insert(elements: &mut BTreeMap<String, SensitiveText>, key: &str, value: &[u8]) {
    // The strict wire alphabet was checked before these legacy field projections.
    if let Ok(text) = std::str::from_utf8(value) {
        elements.insert(key.to_owned(), SecretString::from(text.to_owned()));
    }
}
pub(super) fn fragment(value: &[u8]) -> Result<MrzDate6, DataGroupValidationError> {
    MrzDate6::from_slice(value, ValidationContext::Dg1Mrz)
}
