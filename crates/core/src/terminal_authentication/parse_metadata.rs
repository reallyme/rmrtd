// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::TaErrorReason as R;
use time::{Date, Month};
const COUNTRY_CODE_BYTES: usize = 2;
const SEQUENCE_NUMBER_BYTES: usize = 5;
const MIN_REFERENCE_BYTES: usize = 7;
const MAX_REFERENCE_BYTES: usize = 16;
const REFERENCE_HEADER_BYTES: usize = 2;
const EF_CVCA_BYTES: usize = 36;

/// Borrowed institutional key identifier; country allocation and issuer trust are
/// separate from this wire-format validation and exact reference matching.
pub struct CvcReferenceView<'a> {
    raw: &'a [u8],
    sequence_start: usize,
}
impl<'a> CvcReferenceView<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, R> {
        // BSI TR-03110-3 A.7.1 and D.2.1.4: 2F country, 9V mnemonic,
        // 5F uppercase alphanumeric sequence; no unassigned Latin-1 controls.
        if !(MIN_REFERENCE_BYTES..=MAX_REFERENCE_BYTES).contains(&raw.len())
            || !raw[..COUNTRY_CODE_BYTES].iter().all(u8::is_ascii_uppercase)
            || raw.iter().any(|b| *b < 0x20 || (0x7f..=0x9f).contains(b))
        {
            return Err(R::Reference);
        }
        let sequence = raw
            .len()
            .checked_sub(SEQUENCE_NUMBER_BYTES)
            .ok_or(R::Arithmetic)?;
        if !raw[sequence..]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return Err(R::Reference);
        }
        Ok(Self {
            raw,
            sequence_start: sequence,
        })
    }
    pub fn encoded(&self) -> &'a [u8] {
        self.raw
    }
    pub fn country(&self) -> &'a [u8] {
        &self.raw[..COUNTRY_CODE_BYTES]
    }
    pub fn mnemonic(&self) -> &'a [u8] {
        &self.raw[COUNTRY_CODE_BYTES..self.sequence_start]
    }
    pub fn sequence(&self) -> &'a [u8] {
        &self.raw[self.sequence_start..]
    }
}

/// Public institutional certificate date, interpreted in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CvcDate(Date);
impl CvcDate {
    pub fn from_ymd(year: i32, month: u32, day: u32) -> Result<Self, R> {
        if !(2000..=2099).contains(&year) {
            return Err(R::Date);
        }
        let month =
            Month::try_from(u8::try_from(month).map_err(|_| R::Date)?).map_err(|_| R::Date)?;
        let day = u8::try_from(day).map_err(|_| R::Date)?;
        Date::from_calendar_date(year, month, day)
            .map(Self)
            .map_err(|_| R::Date)
    }
    pub fn parse(raw: &[u8]) -> Result<Self, R> {
        // BSI TR-03110-3 D.2.1.3: six unpacked BCD digits, year 20YY.
        let [y1, y2, m1, m2, d1, d2] = raw else {
            return Err(R::Date);
        };
        if raw.iter().any(|b| *b > 9) {
            return Err(R::Date);
        }
        let pair = |a: u8, b: u8| {
            u32::from(a)
                .checked_mul(10)
                .and_then(|v| v.checked_add(u32::from(b)))
                .ok_or(R::Arithmetic)
        };
        let year = i32::try_from(pair(*y1, *y2)?)
            .map_err(|_| R::Arithmetic)?
            .checked_add(2000)
            .ok_or(R::Arithmetic)?;
        Self::from_ymd(year, pair(*m1, *m2)?, pair(*d1, *d2)?)
    }
    pub fn utc_date(self) -> Date {
        self.0
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CvcRole {
    Cvca,
    DomesticDv,
    ForeignDv,
    InspectionSystem,
}
impl CvcRole {
    pub fn bits(self) -> u8 {
        match self {
            Self::Cvca => 0xc0,
            Self::DomesticDv => 0x80,
            Self::ForeignDv => 0x40,
            Self::InspectionSystem => 0,
        }
    }
}
/// Public authorization vocabulary, never identity data or a grant by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CvcRights(u8);
impl CvcRights {
    pub const NONE: Self = Self(0);
    pub const DG3: Self = Self(1);
    pub const DG4: Self = Self(2);
    pub const DG3_AND_DG4: Self = Self(3);
    pub fn bits(self) -> u8 {
        self.0
    }
    pub fn allows(self, requested: Self) -> bool {
        self.0 & requested.0 == requested.0
    }
    pub(super) fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
    pub(super) fn authorization(byte: u8) -> Result<(CvcRole, Self), R> {
        // ICAO 9303-11 Appendix K.1: bits 2..5 remain reserved.
        if byte & 0x3c != 0 {
            return Err(R::Authorization);
        }
        let role = match byte & 0xc0 {
            0xc0 => CvcRole::Cvca,
            0x80 => CvcRole::DomesticDv,
            0x40 => CvcRole::ForeignDv,
            _ => CvcRole::InspectionSystem,
        };
        Ok((role, Self(byte & 3)))
    }
}
pub struct CvcaFileView<'a> {
    current: CvcReferenceView<'a>,
    previous: Option<CvcReferenceView<'a>>,
}
impl<'a> CvcaFileView<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, R> {
        // ICAO 9303-11 Appendix K.2: exactly 36 bytes, at most two CAR
        // objects, newest first, followed only by zero padding.
        if raw.len() != EF_CVCA_BYTES {
            return Err(R::Length);
        }
        let (current, used) = reference_object(raw)?;
        let tail = raw.get(used..).ok_or(R::Length)?;
        let (previous, tail) = if tail.first() == Some(&0x42) {
            let (previous, used) = reference_object(tail)?;
            if previous.encoded() == current.encoded() {
                return Err(R::Duplicate);
            }
            (Some(previous), tail.get(used..).ok_or(R::Length)?)
        } else {
            (None, tail)
        };
        if tail.iter().any(|b| *b != 0) {
            return Err(R::Structure);
        }
        Ok(Self { current, previous })
    }
    pub fn current(&self) -> &CvcReferenceView<'a> {
        &self.current
    }
    pub fn previous(&self) -> Option<&CvcReferenceView<'a>> {
        self.previous.as_ref()
    }
    pub fn contains(&self, reference: &CvcReferenceView<'_>) -> bool {
        self.current.encoded() == reference.encoded()
            || self
                .previous
                .as_ref()
                .is_some_and(|p| p.encoded() == reference.encoded())
    }
}
fn reference_object(raw: &[u8]) -> Result<(CvcReferenceView<'_>, usize), R> {
    if raw.first() != Some(&0x42) {
        return Err(R::Structure);
    }
    let size = usize::from(*raw.get(1).ok_or(R::Length)?);
    if !(MIN_REFERENCE_BYTES..=MAX_REFERENCE_BYTES).contains(&size) {
        return Err(R::Reference);
    }
    let end = REFERENCE_HEADER_BYTES
        .checked_add(size)
        .ok_or(R::Arithmetic)?;
    Ok((
        CvcReferenceView::parse(raw.get(REFERENCE_HEADER_BYTES..end).ok_or(R::Length)?)?,
        end,
    ))
}
