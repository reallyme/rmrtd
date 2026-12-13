// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{MrzDocumentType, numbers, positions::Positions};
use crate::errors::{DataGroupValidationError, MrzErrorReason};
use crate::memory::SensitiveText;
use secrecy::{ExposeSecret, SecretString};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Protected sex field. Explicit wire exports have a caller-managed lifetime.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct MrzSex {
    code: u8,
}
impl MrzSex {
    pub fn from_wire(code: u8) -> Result<Self, MrzErrorReason> {
        if matches!(code, b'M' | b'F' | b'<') {
            Ok(Self { code })
        } else {
            Err(MrzErrorReason::InvalidSex)
        }
    }
    pub fn wire_code(&self) -> Option<u8> {
        matches!(self.code, b'M' | b'F' | b'<').then_some(self.code)
    }
}
impl std::fmt::Debug for MrzSex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MrzSex([REDACTED])")
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameCompleteness {
    Padded,
    PossiblyTruncated,
}
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MrzIdentity {
    number: SensitiveText,
    primary: SensitiveText,
    secondary: SensitiveText,
    optional1: SensitiveText,
    optional2: SensitiveText,
    sex: MrzSex,
    #[zeroize(skip)]
    completeness: NameCompleteness,
}
impl MrzIdentity {
    pub(super) fn from_wire(
        layout: MrzDocumentType,
        raw: &[u8],
        p: &Positions,
    ) -> Result<Self, DataGroupValidationError> {
        let parts = numbers::read(layout, raw, p)?;
        let names = &raw[p.names.clone()];
        if !names
            .iter()
            .all(|byte| byte.is_ascii_uppercase() || *byte == b'<')
            || names.iter().all(|byte| *byte == b'<')
        {
            return Err(MrzErrorReason::InvalidName.into());
        }
        let text = std::str::from_utf8(super::trim_trailing_fillers(names))
            .map_err(|_| MrzErrorReason::InvalidName)?;
        let (primary, secondary) = text.split_once("<<").unwrap_or((text, ""));
        // Part 3, 4.6 separates name components with one filler and the two
        // identifiers with two. Padding belongs at the end, never before data.
        if primary.is_empty()
            || primary.starts_with('<')
            || secondary.starts_with('<')
            || secondary.contains("<<")
        {
            return Err(MrzErrorReason::InvalidName.into());
        }
        Ok(Self {
            number: secret_ascii(&parts.number)?,
            primary: normalize(primary),
            secondary: normalize(secondary),
            optional1: secret_ascii(&parts.optional1)?,
            optional2: secret_ascii(&parts.optional2)?,
            sex: MrzSex::from_wire(raw[p.sex])?,
            completeness: if names.last() == Some(&b'<') {
                NameCompleteness::Padded
            } else {
                NameCompleteness::PossiblyTruncated
            },
        })
    }
    pub fn document_number(&self) -> &str {
        self.number.expose_secret()
    }
    pub fn primary_name(&self) -> &str {
        self.primary.expose_secret()
    }
    pub fn secondary_name(&self) -> &str {
        self.secondary.expose_secret()
    }
    pub fn optional_data1(&self) -> &str {
        self.optional1.expose_secret()
    }
    pub fn optional_data2(&self) -> &str {
        self.optional2.expose_secret()
    }
    pub fn sex(&self) -> &MrzSex {
        &self.sex
    }
    pub fn name_completeness(&self) -> NameCompleteness {
        self.completeness
    }
}
fn secret_ascii(bytes: &[u8]) -> Result<SensitiveText, MrzErrorReason> {
    Ok(SecretString::from(
        std::str::from_utf8(bytes)
            .map_err(|_| MrzErrorReason::InvalidDocumentNumber)?
            .to_owned(),
    ))
}
fn normalize(text: &str) -> SensitiveText {
    SecretString::from(text.trim_end_matches('<').replace('<', " "))
}
impl std::fmt::Debug for MrzIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MrzIdentity([REDACTED])")
    }
}
