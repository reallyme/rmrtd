// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::FaceErrorReason as Reason;
pub(super) struct Cursor<'a> {
    input: &'a [u8],
    offset: usize,
}
impl<'a> Cursor<'a> {
    pub fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }
    pub fn position(&self) -> usize {
        self.offset
    }
    pub fn read(&mut self, length: usize) -> Result<&'a [u8], Reason> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or(Reason::ArithmeticOverflow)?;
        let bytes = self.input.get(self.offset..end).ok_or(Reason::Truncated)?;
        self.offset = end;
        Ok(bytes)
    }
    pub fn u16(&mut self) -> Result<u16, Reason> {
        let bytes = self.read(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }
    pub fn u32(&mut self) -> Result<u32, Reason> {
        let bytes = self.read(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }
    pub fn remaining(&self) -> Result<usize, Reason> {
        self.input
            .len()
            .checked_sub(self.offset)
            .ok_or(Reason::ArithmeticOverflow)
    }
}
