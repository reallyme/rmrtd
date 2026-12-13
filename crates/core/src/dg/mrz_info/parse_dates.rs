// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::{MrzErrorReason, ValidationContext};
use crate::memory::MrzDate6;
use secrecy::ExposeSecret;
use time::{Date, Month};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MrzDateRole {
    Birth,
    Expiry,
}
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MrzDate {
    raw: MrzDate6,
}
impl MrzDate {
    pub fn parse(bytes: &[u8], role: MrzDateRole) -> Result<Self, MrzErrorReason> {
        if bytes.len() != 6
            || !bytes
                .iter()
                .all(|byte| byte.is_ascii_digit() || (*byte == b'<' && role == MrzDateRole::Birth))
        {
            return Err(MrzErrorReason::InvalidDate);
        }
        // Doc 9303 Part 3 4.8 permits unknown birth-date positions. Validate
        // calendar feasibility without selecting a century or filling unknown digits.
        let mut possible = false;
        for month_number in 1..=12_u8 {
            if !pair_matches(&bytes[2..4], month_number) {
                continue;
            }
            let month = Month::try_from(month_number).map_err(|_| MrzErrorReason::InvalidDate)?;
            for day in 1..=31_u8 {
                if pair_matches(&bytes[4..6], day)
                    && (0..100_u8).any(|year| {
                        pair_matches(&bytes[..2], year)
                            && Date::from_calendar_date(2000 + i32::from(year), month, day).is_ok()
                    })
                {
                    possible = true;
                    break;
                }
            }
            if possible {
                break;
            }
        }
        if !possible {
            return Err(MrzErrorReason::InvalidDate);
        }
        Ok(Self {
            raw: MrzDate6::from_slice(bytes, ValidationContext::Dg1Mrz)
                .map_err(|_| MrzErrorReason::InvalidDate)?,
        })
    }
    pub fn raw(&self) -> &MrzDate6 {
        &self.raw
    }
    pub fn resolve(&self, window: DateWindow) -> DateResolution {
        let raw = self.raw.expose_secret();
        if raw.iter().all(|byte| *byte == b'<') {
            return DateResolution::Unknown;
        }
        if raw.contains(&b'<') {
            return DateResolution::Partial;
        }
        if !raw.iter().all(u8::is_ascii_digit) {
            return DateResolution::OutOfWindow;
        }
        let mut result = None;
        for year in window.first.year()..=window.last.year() {
            let Ok(year_suffix) = u8::try_from(year.rem_euclid(100)) else {
                continue;
            };
            if !pair_matches(&raw[..2], year_suffix) {
                continue;
            }
            let month = (raw[2] - b'0') * 10 + (raw[3] - b'0');
            let day = (raw[4] - b'0') * 10 + (raw[5] - b'0');
            let candidate = CalendarDate { year, month, day };
            if let Some(date) = candidate.expose_date()
                && date >= window.first
                && date <= window.last
            {
                if result.is_some() {
                    return DateResolution::Ambiguous;
                }
                result = Some(candidate);
            }
        }
        match result {
            Some(value) => DateResolution::Unique(value),
            None => DateResolution::OutOfWindow,
        }
    }
}
fn pair_matches(raw: &[u8], value: u8) -> bool {
    let digits = [value / 10, value % 10];
    raw.iter()
        .zip(digits)
        .all(|(byte, digit)| *byte == b'<' || *byte == b'0' + digit)
}
/// Deployment policy bounds, never holder data. No implicit century pivot is used.
#[derive(Debug, Clone, Copy)]
pub struct DateWindow {
    first: Date,
    last: Date,
}
impl DateWindow {
    pub fn new(first: Date, last: Date) -> Result<Self, MrzErrorReason> {
        const MAX_WINDOW_YEARS: i32 = 400;
        if first > last
            || first.year() < 1
            || last.year() > 9999
            || last
                .year()
                .checked_sub(first.year())
                .ok_or(MrzErrorReason::InvalidPolicy)?
                > MAX_WINDOW_YEARS
        {
            return Err(MrzErrorReason::InvalidPolicy);
        }
        Ok(Self { first, last })
    }
}
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CalendarDate {
    year: i32,
    month: u8,
    day: u8,
}
impl CalendarDate {
    /// Explicit caller export; the returned calendar value has its own lifetime.
    pub fn expose_date(&self) -> Option<Date> {
        Date::from_calendar_date(self.year, Month::try_from(self.month).ok()?, self.day).ok()
    }
}
#[derive(Zeroize, ZeroizeOnDrop)]
pub enum DateResolution {
    Unknown,
    Partial,
    OutOfWindow,
    Ambiguous,
    Unique(CalendarDate),
}
macro_rules! redacted {
    ($name:ty) => {
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("[REDACTED_DATE]")
            }
        }
    };
}
redacted!(MrzDate);
redacted!(CalendarDate);
redacted!(DateResolution);

#[derive(Debug, Clone, Copy)]
pub struct MrzDatePolicy {
    as_of: Date,
    birth: DateWindow,
    expiry: DateWindow,
}
impl MrzDatePolicy {
    pub fn new(as_of: Date, birth: DateWindow, expiry: DateWindow) -> Result<Self, MrzErrorReason> {
        if birth.last > as_of {
            return Err(MrzErrorReason::InvalidPolicy);
        }
        Ok(Self {
            as_of,
            birth,
            expiry,
        })
    }
    pub fn evaluate(&self, birth: &MrzDate, expiry: &MrzDate) -> MrzDateAssessment {
        let birth = birth.resolve(self.birth);
        let expiry = expiry.resolve(self.expiry);
        let status = match &expiry {
            DateResolution::Unique(date) => match date.expose_date() {
                Some(value) if value < self.as_of => ExpiryStatus::Expired,
                Some(_) => ExpiryStatus::WithinValidity,
                None => ExpiryStatus::Indeterminate,
            },
            _ => ExpiryStatus::Indeterminate,
        };
        MrzDateAssessment {
            birth,
            expiry,
            status,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiryStatus {
    Expired,
    WithinValidity,
    Indeterminate,
}
pub struct MrzDateAssessment {
    pub birth: DateResolution,
    pub expiry: DateResolution,
    pub status: ExpiryStatus,
}
impl ZeroizeOnDrop for MrzDateAssessment {}
