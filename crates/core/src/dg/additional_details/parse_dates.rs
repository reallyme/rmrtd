// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::DetailErrorReason;
use crate::memory::SensitiveText;
use secrecy::ExposeSecret;
use time::{Date, Month};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DateEncoding {
    Ascii,
    PackedDecimal,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DateCompleteness {
    Complete,
    Partial,
    Unknown,
    Erased,
}
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DetailDate {
    text: SensitiveText,
    #[zeroize(skip)]
    encoding: DateEncoding,
}
impl DetailDate {
    pub(super) fn parse(value: &[u8], birth: bool) -> Result<Self, DetailErrorReason> {
        let (digits, encoding) = digits(value, 8)?;
        let year =
            i32::try_from(number(&digits[..4])).map_err(|_| DetailErrorReason::InvalidDate)?;
        let month = number(&digits[4..6]);
        let day = number(&digits[6..8]);
        // Part 10 table 72 note uses whole zero-valued birth-date components.
        // Unknown components remain unknown; no century or current date is inferred.
        let valid = if birth {
            month <= 12
                && day <= 31
                && if year == 0 {
                    possible(2000, month, day)
                } else {
                    possible(year, month, day)
                }
        } else {
            year != 0 && calendar_date(year, month, day).is_some()
        };
        if !valid {
            return Err(DetailErrorReason::InvalidDate);
        }
        Ok(Self {
            text: super::text::decode(&digits, 8)?,
            encoding,
        })
    }
    pub fn text(&self) -> &SensitiveText {
        &self.text
    }
    pub fn encoding(&self) -> DateEncoding {
        self.encoding
    }
    pub fn completeness(&self) -> DateCompleteness {
        let bytes = self.text.expose_secret().as_bytes();
        if bytes.len() != 8 || !bytes.iter().all(u8::is_ascii_digit) {
            DateCompleteness::Erased
        } else if bytes == b"00000000" {
            DateCompleteness::Unknown
        } else if bytes.get(..4) == Some(b"0000")
            || bytes.get(4..6) == Some(b"00")
            || bytes.get(6..8) == Some(b"00")
        {
            DateCompleteness::Partial
        } else {
            DateCompleteness::Complete
        }
    }
    /// Caller-managed calendar export. Partial and erased values cannot become dates.
    pub fn expose_calendar_date(&self) -> Option<Date> {
        let raw = self.text.expose_secret().as_bytes();
        if self.completeness() != DateCompleteness::Complete {
            return None;
        }
        calendar_date(
            i32::try_from(number(&raw[..4])).ok()?,
            number(&raw[4..6]),
            number(&raw[6..8]),
        )
    }
}
fn possible(year: i32, month: u32, day: u32) -> bool {
    (1..=12).any(|m| {
        (month == 0 || m == month)
            && (1..=31).any(|d| (day == 0 || d == day) && calendar_date(year, m, d).is_some())
    })
}

fn calendar_date(year: i32, month: u32, day: u32) -> Option<Date> {
    let month = Month::try_from(u8::try_from(month).ok()?).ok()?;
    Date::from_calendar_date(year, month, u8::try_from(day).ok()?).ok()
}

// Every caller supplies a validated two- or four-digit slice, bounded by 9999.
fn number(digits: &[u8]) -> u32 {
    let mut value = 0_u32;
    for byte in digits {
        value = value * 10 + u32::from(*byte - b'0');
    }
    value
}

fn digits(
    value: &[u8],
    width: usize,
) -> Result<(Zeroizing<Vec<u8>>, DateEncoding), DetailErrorReason> {
    let mut output = Zeroizing::new(Vec::new());
    output
        .try_reserve_exact(width)
        .map_err(|_| DetailErrorReason::AllocationFailed)?;
    let encoding = if value.len() == width {
        output.extend_from_slice(value);
        DateEncoding::Ascii
    } else if value.len().checked_mul(2) == Some(width) {
        for byte in value {
            let high = byte >> 4;
            let low = byte & 15;
            if high > 9 || low > 9 {
                return Err(DetailErrorReason::InvalidDate);
            }
            output.push(b'0' + high);
            output.push(b'0' + low);
        }
        DateEncoding::PackedDecimal
    } else {
        return Err(DetailErrorReason::InvalidDate);
    };
    if !output.iter().all(u8::is_ascii_digit) {
        return Err(DetailErrorReason::InvalidDate);
    }
    Ok((output, encoding))
}
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PersonalizationTimestamp {
    text: SensitiveText,
    #[zeroize(skip)]
    encoding: DateEncoding,
}
impl PersonalizationTimestamp {
    pub(super) fn parse(value: &[u8]) -> Result<Self, DetailErrorReason> {
        let (raw, encoding) = digits(value, 14).map_err(timestamp_reason)?;
        DetailDate::parse(&raw[..8], false).map_err(timestamp_reason)?;
        let hour: u32 = number(&raw[8..10]);
        let minute: u32 = number(&raw[10..12]);
        let second: u32 = number(&raw[12..14]);
        if hour > 23 || minute > 59 || second > 59 {
            return Err(DetailErrorReason::InvalidTimestamp);
        }
        Ok(Self {
            text: super::text::decode(&raw, 14)?,
            encoding,
        })
    }
    pub fn text(&self) -> &SensitiveText {
        &self.text
    }
    pub fn encoding(&self) -> DateEncoding {
        self.encoding
    }
}
impl std::fmt::Debug for DetailDate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DetailDate([REDACTED])")
    }
}
impl std::fmt::Debug for PersonalizationTimestamp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PersonalizationTimestamp([REDACTED])")
    }
}

fn timestamp_reason(reason: DetailErrorReason) -> DetailErrorReason {
    match reason {
        DetailErrorReason::InvalidDate => DetailErrorReason::InvalidTimestamp,
        other => other,
    }
}
