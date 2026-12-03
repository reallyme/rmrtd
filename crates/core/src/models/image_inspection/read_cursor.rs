// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::DisplayedImageErrorReason as Reason;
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
    pub fn remaining(&self) -> Result<usize, Reason> {
        self.input
            .len()
            .checked_sub(self.offset)
            .ok_or(Reason::ArithmeticOverflow)
    }
    pub fn end(&self) -> bool {
        self.offset == self.input.len()
    }
    pub fn read(&mut self, length: usize) -> Result<&'a [u8], Reason> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or(Reason::ArithmeticOverflow)?;
        let result = self
            .input
            .get(self.offset..end)
            .ok_or(Reason::InvalidImage)?;
        self.offset = end;
        Ok(result)
    }
    pub fn set_position(&mut self, offset: usize) -> Result<(), Reason> {
        if offset > self.input.len() {
            return Err(Reason::InvalidImage);
        }
        self.offset = offset;
        Ok(())
    }
    pub fn u8(&mut self) -> Result<u8, Reason> {
        Ok(self.read(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16, Reason> {
        let b = self.read(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    pub fn u32(&mut self) -> Result<u32, Reason> {
        let b = self.read(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    pub fn u64(&mut self) -> Result<u64, Reason> {
        let b = self.read(8)?;
        let value = <[u8; 8]>::try_from(b).map_err(|_| Reason::InvalidImage)?;
        Ok(u64::from_be_bytes(value))
    }
    pub fn segment(&mut self) -> Result<&'a [u8], Reason> {
        let length = usize::from(self.u16()?)
            .checked_sub(2)
            .ok_or(Reason::InvalidImage)?;
        self.read(length)
    }
}
