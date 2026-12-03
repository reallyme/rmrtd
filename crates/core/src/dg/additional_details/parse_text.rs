// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::DetailErrorReason;
use crate::memory::{SensitiveBytes, SensitiveText};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

pub(super) fn protected_bytes(value: &[u8]) -> Result<SensitiveBytes, DetailErrorReason> {
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(value.len())
        .map_err(|_| DetailErrorReason::AllocationFailed)?;
    bytes.extend_from_slice(value);
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *bytes)))
}
pub(super) fn decode(value: &[u8], limit: usize) -> Result<SensitiveText, DetailErrorReason> {
    if value.len() > limit {
        return Err(DetailErrorReason::TextTooLong);
    }
    let text = std::str::from_utf8(value).map_err(|_| DetailErrorReason::InvalidUtf8)?;
    // Local text policy excludes embedded NUL; free-form whitespace is preserved.
    if text.contains('\0') {
        return Err(DetailErrorReason::InvalidText);
    }
    let mut owned = Zeroizing::new(String::new());
    owned
        .try_reserve_exact(text.len())
        .map_err(|_| DetailErrorReason::AllocationFailed)?;
    owned.push_str(text);
    Ok(SecretString::from(std::mem::take(&mut *owned)))
}
pub(super) fn name(value: &[u8]) -> Result<SensitiveText, DetailErrorReason> {
    let text = decode(value, 99)?;
    let content = text.expose_secret();
    // Doc 9303 Part 10 table 72 forbids terminal name fillers; Part 3, 4.6
    // uses one filler between components and two between the two identifiers.
    let (primary, secondary) = content.split_once("<<").unwrap_or((content, ""));
    if content.is_empty()
        || content.starts_with('<')
        || content.ends_with('<')
        || secondary.starts_with('<')
        || secondary.contains("<<")
        || primary.is_empty()
        || content.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || c.is_numeric()
                || c.is_ascii() && !(c.is_ascii_alphabetic() || c == '<')
        })
    {
        return Err(DetailErrorReason::InvalidName);
    }
    Ok(text)
}
pub(super) fn list(value: &[u8], limit: usize) -> Result<Vec<SensitiveText>, DetailErrorReason> {
    let text = decode(value, limit)?;
    let mut output = Vec::new();
    for item in text.expose_secret().split('<') {
        output
            .try_reserve(1)
            .map_err(|_| DetailErrorReason::AllocationFailed)?;
        output.push(decode(item.as_bytes(), limit)?);
    }
    Ok(output)
}
pub(super) fn joined(items: &[SensitiveText]) -> Result<SensitiveText, DetailErrorReason> {
    let length = items
        .iter()
        .try_fold(0_usize, |length, item| {
            length
                .checked_add(item.expose_secret().len())
                .ok_or(DetailErrorReason::ArithmeticOverflow)
        })?
        .checked_add(if items.is_empty() {
            0
        } else {
            items
                .len()
                .checked_sub(1)
                .ok_or(DetailErrorReason::ArithmeticOverflow)?
        })
        .ok_or(DetailErrorReason::ArithmeticOverflow)?;
    let mut output = Zeroizing::new(String::new());
    output
        .try_reserve_exact(length)
        .map_err(|_| DetailErrorReason::AllocationFailed)?;
    for (i, item) in items.iter().enumerate() {
        if i != 0 {
            output.push('<');
        }
        output.push_str(item.expose_secret());
    }
    Ok(SecretString::from(std::mem::take(&mut *output)))
}

pub(super) fn telephone(value: &[u8]) -> Result<SensitiveText, DetailErrorReason> {
    let text = decode(value, 99)?;
    // Local dialing-text policy permits digits and common international notation.
    // E.164 numbering-plan validation needs issuer context and is not inferred.
    if !value
        .iter()
        .all(|b| b.is_ascii_digit() || b"<+-() ".contains(b))
    {
        return Err(DetailErrorReason::InvalidText);
    }
    Ok(text)
}
