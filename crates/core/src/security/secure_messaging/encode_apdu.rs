// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::MAX_COMMAND_DATA_BYTES;
use super::error::SecureMessagingErrorReason as Reason;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedLength(u32);
impl ExpectedLength {
    pub fn new(value: u32) -> Result<Self, Reason> {
        if !(1..=65_536).contains(&value) {
            return Err(Reason::ExpectedLength);
        }
        Ok(Self(value))
    }
    pub fn value(self) -> u32 {
        self.0
    }
    pub(super) fn wire(self) -> ([u8; 2], usize) {
        let bytes = self.0.to_be_bytes();
        if self.0 <= 256 {
            ([bytes[3], 0], 1)
        } else {
            ([bytes[2], bytes[3]], 2)
        }
    }
}
/// Borrowed command data; identity-bearing payloads never enter diagnostics.
/// The basic logical channel is the supported ICAO application profile.
pub struct CommandApduView<'a> {
    header: [u8; 4],
    data: &'a [u8],
    expected: Option<ExpectedLength>,
}
impl<'a> CommandApduView<'a> {
    pub fn new(
        header: [u8; 4],
        data: &'a [u8],
        expected: Option<ExpectedLength>,
    ) -> Result<Self, Reason> {
        if !matches!(header[0], 0 | 0x10) {
            return Err(Reason::CommandClass);
        }
        if data.len() > MAX_COMMAND_DATA_BYTES {
            return Err(Reason::Size);
        }
        Ok(Self {
            header,
            data,
            expected,
        })
    }
    pub fn parse(raw: &'a [u8]) -> Result<Self, Reason> {
        Self::parse_inner(raw, false)
    }
    /// Inspect the outer ISO envelope without treating encrypted body bytes as
    /// plaintext. Basic-channel secure-messaging class bits are normalized only
    /// for this framing view; the received bytes remain unchanged.
    pub(crate) fn parse_transport(raw: &'a [u8]) -> Result<Self, Reason> {
        Self::parse_inner(raw, true)
    }
    fn parse_inner(raw: &'a [u8], transport: bool) -> Result<Self, Reason> {
        let mut header: [u8; 4] = raw
            .get(..4)
            .ok_or(Reason::Command)?
            .try_into()
            .map_err(|_| Reason::Command)?;
        if transport && matches!(header[0], 0x0c | 0x1c) {
            header[0] &= !0x0c;
        }
        if raw.len() == 4 {
            return Self::new(header, &[], None);
        }
        let first = *raw.get(4).ok_or(Reason::Command)?;
        if raw.len() == 5 {
            return Self::new(header, &[], Some(short_le(first)?));
        }
        let (start, data_length, le_width) = if first == 0 {
            let width = raw.get(5..7).ok_or(Reason::Command)?;
            let value = u16::from_be_bytes([width[0], width[1]]);
            if raw.len() == 7 {
                return Self::new(header, &[], Some(extended_le(value)?));
            }
            if value == 0 {
                return Err(Reason::Command);
            }
            (7_usize, usize::from(value), 2_usize)
        } else {
            (5, usize::from(first), 1)
        };
        let end = start.checked_add(data_length).ok_or(Reason::Arithmetic)?;
        let data = raw.get(start..end).ok_or(Reason::Command)?;
        let expected = if raw.len() == end {
            None
        } else {
            let tail = raw.get(end..).ok_or(Reason::Command)?;
            if tail.len() != le_width {
                return Err(Reason::Command);
            }
            Some(if le_width == 1 {
                short_le(tail[0])?
            } else {
                extended_le(u16::from_be_bytes([tail[0], tail[1]]))?
            })
        };
        Self::new(header, data, expected)
    }
    pub fn header(&self) -> [u8; 4] {
        self.header
    }
    pub fn data(&self) -> &'a [u8] {
        self.data
    }
    pub fn expected_length(&self) -> Option<ExpectedLength> {
        self.expected
    }
}
fn short_le(value: u8) -> Result<ExpectedLength, Reason> {
    ExpectedLength::new(if value == 0 { 256 } else { u32::from(value) })
}
fn extended_le(value: u16) -> Result<ExpectedLength, Reason> {
    ExpectedLength::new(if value == 0 { 65_536 } else { u32::from(value) })
}
impl std::fmt::Debug for CommandApduView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CommandApduView([REDACTED])")
    }
}
