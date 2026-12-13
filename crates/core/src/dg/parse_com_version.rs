// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::LdsErrorReason;
use std::fmt::{Display, Formatter};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LdsVersion([u8; 4]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnicodeVersion([u8; 6]);

fn decimal<const N: usize>(bytes: &[u8]) -> Result<[u8; N], LdsErrorReason> {
    let value = <[u8; N]>::try_from(bytes).map_err(|_| LdsErrorReason::VersionLength)?;
    if !value.iter().all(u8::is_ascii_digit) {
        return Err(LdsErrorReason::VersionDigit);
    }
    Ok(value)
}

impl LdsVersion {
    pub fn parse(bytes: &[u8]) -> Result<Self, LdsErrorReason> {
        let value = decimal::<4>(bytes)?;
        // Doc 9303 Part 10 §4.6.1.1 assigns both LDS components the range 01–99.
        if value[..2] == *b"00" || value[2..] == *b"00" {
            return Err(LdsErrorReason::VersionRange);
        }
        Ok(Self(value))
    }

    pub fn encoded(&self) -> &[u8; 4] {
        &self.0
    }
}

impl UnicodeVersion {
    pub fn parse(bytes: &[u8]) -> Result<Self, LdsErrorReason> {
        decimal(bytes).map(Self)
    }

    pub fn encoded(&self) -> &[u8; 6] {
        &self.0
    }
}

fn pair(bytes: &[u8; 2]) -> u16 {
    // Only validated ASCII digits reach this projection; the largest value is 99.
    u16::from(bytes[0] - b'0') * 10 + u16::from(bytes[1] - b'0')
}

impl Display for LdsVersion {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let [a, b, c, d] = self.0;
        write!(f, "{}.{}", pair(&[a, b]), pair(&[c, d]))
    }
}

impl Display for UnicodeVersion {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{}.{}.{}", pair(&[a, b]), pair(&[c, d]), pair(&[e, g]))
    }
}
