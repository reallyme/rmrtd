// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{BiometricFormat, BiometricKind, BiometricSubtype, header_dates};
use crate::errors::{BiometricErrorReason as Reason, DataGroupValidationError};
use crate::parsing::ber_tlv::parse_tlv_prefix;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderTag {
    PatronVersion,
    BiometricType,
    BiometricSubtype,
    CreationDate,
    ValidityPeriod,
    Creator,
    FormatOwner,
    FormatType,
}
impl HeaderTag {
    pub const ALL: [Self; 8] = [
        Self::PatronVersion,
        Self::BiometricType,
        Self::BiometricSubtype,
        Self::CreationDate,
        Self::ValidityPeriod,
        Self::Creator,
        Self::FormatOwner,
        Self::FormatType,
    ];
    pub fn tag(self) -> u32 {
        match self {
            Self::PatronVersion => 0x80,
            Self::BiometricType => 0x81,
            Self::BiometricSubtype => 0x82,
            Self::CreationDate => 0x83,
            Self::ValidityPeriod => 0x85,
            Self::Creator => 0x86,
            Self::FormatOwner => 0x87,
            Self::FormatType => 0x88,
        }
    }
    fn index(self) -> usize {
        match self {
            Self::PatronVersion => 0,
            Self::BiometricType => 1,
            Self::BiometricSubtype => 2,
            Self::CreationDate => 3,
            Self::ValidityPeriod => 4,
            Self::Creator => 5,
            Self::FormatOwner => 6,
            Self::FormatType => 7,
        }
    }
    pub fn from_tag(tag: u32) -> Result<Self, Reason> {
        Self::ALL
            .into_iter()
            .find(|field| field.tag() == tag)
            .ok_or(Reason::UnknownHeaderField)
    }
}
/// Borrowed, validated LDS patron header; no identity-bearing diagnostic rendering.
pub struct StandardBiometricHeaderView<'a> {
    raw: &'a [u8],
    fields: [Option<&'a [u8]>; 8],
    format: BiometricFormat,
    kind: BiometricKind,
}
impl<'a> StandardBiometricHeaderView<'a> {
    pub fn parse(raw: &'a [u8], kind: BiometricKind) -> Result<Self, DataGroupValidationError> {
        let mut fields = [None; 8];
        let mut remainder = raw;
        // Doc 9303 Part 10 tables 44/47/54 define the closed LDS patron header.
        // A fixed collection bounds work and rejects duplicates before ownership.
        while !remainder.is_empty() {
            let (field, width) = parse_tlv_prefix(remainder)?;
            let tag = HeaderTag::from_tag(field.tag)?;
            if fields[tag.index()].is_some() {
                return Err(Reason::DuplicateHeaderField.into());
            }
            check_field(tag, field.value, kind)?;
            fields[tag.index()] = Some(field.value);
            remainder = &remainder[width..];
        }
        let owner =
            short(fields[HeaderTag::FormatOwner.index()].ok_or(Reason::MissingHeaderField)?)?;
        let format =
            short(fields[HeaderTag::FormatType.index()].ok_or(Reason::MissingHeaderField)?)?;
        let format = BiometricFormat::from_identifiers(owner, format)?;
        if format.kind() != kind {
            return Err(Reason::BiometricType.into());
        }
        if kind != BiometricKind::Face && fields[HeaderTag::BiometricSubtype.index()].is_none() {
            return Err(Reason::MissingHeaderField.into());
        }
        Ok(Self {
            raw,
            fields,
            format,
            kind,
        })
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn get(&self, tag: HeaderTag) -> Option<&'a [u8]> {
        self.fields[tag.index()]
    }
    pub fn format(&self) -> BiometricFormat {
        self.format
    }
    pub fn subtype(&self) -> Result<Option<BiometricSubtype>, Reason> {
        self.get(HeaderTag::BiometricSubtype)
            .map(|v| BiometricSubtype::from_byte(self.kind, v[0]))
            .transpose()
    }
}
fn short(value: &[u8]) -> Result<u16, Reason> {
    let bytes = <[u8; 2]>::try_from(value).map_err(|_| Reason::HeaderLength)?;
    Ok(u16::from_be_bytes(bytes))
}
fn check_field(tag: HeaderTag, value: &[u8], kind: BiometricKind) -> Result<(), Reason> {
    let valid_length = match tag {
        HeaderTag::PatronVersion | HeaderTag::FormatOwner | HeaderTag::FormatType => {
            value.len() == 2
        }
        HeaderTag::BiometricType => (1..=3).contains(&value.len()),
        HeaderTag::BiometricSubtype => value.len() == 1,
        HeaderTag::CreationDate => value.len() == 7,
        HeaderTag::ValidityPeriod => value.len() == 8,
        HeaderTag::Creator => value.len() == 4,
    };
    if !valid_length {
        return Err(Reason::HeaderLength);
    }
    match tag {
        HeaderTag::PatronVersion if value != [1, 1] => Err(Reason::HeaderVersion),
        HeaderTag::BiometricType => {
            let mut number = 0_u32;
            for byte in value {
                number = number
                    .checked_mul(256)
                    .and_then(|n| n.checked_add(u32::from(*byte)))
                    .ok_or(Reason::ArithmeticOverflow)?;
            }
            if number != kind.biometric_type() {
                return Err(Reason::BiometricType);
            }
            Ok(())
        }
        HeaderTag::BiometricSubtype => BiometricSubtype::from_byte(kind, value[0]).map(|_| ()),
        HeaderTag::CreationDate => header_dates::creation(value),
        HeaderTag::ValidityPeriod => header_dates::validity(value),
        _ => Ok(()),
    }
}
impl std::fmt::Debug for StandardBiometricHeaderView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StandardBiometricHeaderView([REDACTED])")
    }
}
