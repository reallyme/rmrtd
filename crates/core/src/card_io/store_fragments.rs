// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{CardErrorReason as R, MAX_CARD_FILE_BYTES};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MissingRange {
    offset: usize,
    length: usize,
}
impl MissingRange {
    pub fn offset(self) -> usize {
        self.offset
    }
    pub fn length(self) -> usize {
        self.length
    }
}
/// Fixed-size storage never reallocates identity bytes. Presence is tracked
/// separately: unwritten zeros can never masquerade as received evidence.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct FragmentCache {
    bytes: Vec<u8>,
    present: Vec<u8>,
    count: usize,
    high_water: usize,
}
impl FragmentCache {
    pub fn new(length: usize) -> Result<Self, R> {
        if length > MAX_CARD_FILE_BYTES {
            return Err(R::Limits);
        }
        length.checked_mul(2).ok_or(R::Arithmetic)?;
        Ok(Self {
            bytes: allocate(length)?,
            present: allocate(length)?,
            count: 0,
            high_water: 0,
        })
    }
    pub fn len(&self) -> usize {
        self.bytes.len()
    }
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
    pub fn buffered_bytes(&self) -> usize {
        self.count
    }
    pub fn high_water(&self) -> usize {
        self.high_water
    }
    pub fn clear(&mut self) {
        self.bytes.as_mut_slice().zeroize();
        self.present.as_mut_slice().zeroize();
        self.count = 0;
        self.high_water = 0;
    }
    pub fn insert(&mut self, offset: usize, data: &[u8]) -> Result<(), R> {
        let range = self.range(offset, data.len())?;
        // A conflicting overlap means the evidence changed. Validate the whole
        // overlap before mutation, so rejection leaves the cache unchanged.
        for (index, byte) in range.clone().zip(data) {
            if self.present[index] != 0 && self.bytes[index] != *byte {
                return Err(R::CacheConflict);
            }
        }
        let added = range.clone().filter(|i| self.present[*i] == 0).count();
        let count = self.count.checked_add(added).ok_or(R::Arithmetic)?;
        self.bytes[range.clone()].copy_from_slice(data);
        self.present[range.clone()].fill(1);
        self.count = count;
        if !data.is_empty() {
            self.high_water = self.high_water.max(range.end);
        }
        Ok(())
    }
    pub fn merge_from(&mut self, other: &Self) -> Result<(), R> {
        if self.len() != other.len() {
            return Err(R::Bounds);
        }
        for index in 0..self.len() {
            if other.present[index] != 0
                && self.present[index] != 0
                && self.bytes[index] != other.bytes[index]
            {
                return Err(R::CacheConflict);
            }
        }
        for index in 0..self.len() {
            if other.present[index] != 0 && self.present[index] == 0 {
                self.bytes[index] = other.bytes[index];
                self.present[index] = 1;
                self.count = self.count.checked_add(1).ok_or(R::Arithmetic)?;
                self.high_water = self
                    .high_water
                    .max(index.checked_add(1).ok_or(R::Arithmetic)?);
            }
        }
        Ok(())
    }
    pub fn missing(&self, offset: usize, length: usize) -> Result<Option<MissingRange>, R> {
        let range = self.range(offset, length)?;
        let Some(start) = range.clone().find(|i| self.present[*i] == 0) else {
            return Ok(None);
        };
        let end = (start..range.end)
            .find(|i| self.present[*i] != 0)
            .unwrap_or(range.end);
        Ok(Some(MissingRange {
            offset: start,
            length: end.checked_sub(start).ok_or(R::Arithmetic)?,
        }))
    }
    pub fn contiguous(&self, offset: usize) -> Result<usize, R> {
        let range = self.range(offset, self.len().checked_sub(offset).ok_or(R::Bounds)?)?;
        Ok(range.take_while(|i| self.present[*i] != 0).count())
    }
    pub fn get(&self, offset: usize, length: usize) -> Result<&[u8], R> {
        let range = self.range(offset, length)?;
        if self.present[range.clone()].contains(&0) {
            return Err(R::CacheMiss);
        }
        Ok(&self.bytes[range])
    }
    fn range(&self, offset: usize, length: usize) -> Result<std::ops::Range<usize>, R> {
        let end = offset.checked_add(length).ok_or(R::Arithmetic)?;
        if end > self.len() {
            return Err(R::Bounds);
        }
        Ok(offset..end)
    }
}
pub(super) fn allocate(length: usize) -> Result<Vec<u8>, R> {
    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve_exact(length).map_err(|_| R::Allocation)?;
    out.resize(length, 0);
    Ok(std::mem::take(&mut *out))
}
