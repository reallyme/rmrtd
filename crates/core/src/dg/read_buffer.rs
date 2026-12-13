// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]
use crate::errors::{BerTlvErrorReason, DataGroupValidationError, PassportValidationError};
use crate::memory::SensitiveBytes;
use crate::parsing::ber_tlv::{decode_definite_length_prefix, decode_tag_prefix, parse_tlv_exact};
use rmrtd_crypto::protocol_primitives::calc_hash;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Each clone has its own zeroizing owner; no raw/body copy escapes protection.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct DataGroupBuffer {
    raw: SensitiveBytes,
    body_start: usize,
    pos: usize,
}

impl std::fmt::Debug for DataGroupBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataGroupBuffer")
            .field("length", &self.raw.len())
            .field("position", &self.pos)
            .field("data", &"[REDACTED]")
            .finish()
    }
}

fn boundary(reason: BerTlvErrorReason) -> DataGroupValidationError {
    DataGroupValidationError::BerTlv(reason)
}

fn checked_add(left: usize, right: usize) -> Result<usize, DataGroupValidationError> {
    left.checked_add(right)
        .ok_or(boundary(BerTlvErrorReason::ArithmeticOverflow))
}

fn protected_copy(bytes: &[u8]) -> Result<SensitiveBytes, DataGroupValidationError> {
    let mut owned = Vec::new();
    owned
        .try_reserve_exact(bytes.len())
        .map_err(|_| boundary(BerTlvErrorReason::AllocationFailed))?;
    owned.extend_from_slice(bytes);
    Ok(SensitiveBytes::from_vec(owned))
}

impl DataGroupBuffer {
    pub fn new(raw: &[u8]) -> Result<Self, DataGroupValidationError> {
        // X.690 8.1.3.3 binds the content size to the definite length. Validate
        // the standalone envelope before allocating and retain its exact encoding.
        let root = parse_tlv_exact(raw)?;
        let body_start = raw
            .len()
            .checked_sub(root.value.len())
            .ok_or(boundary(BerTlvErrorReason::ArithmeticOverflow))?;
        Ok(Self {
            raw: protected_copy(raw)?,
            body_start,
            pos: body_start,
        })
    }

    pub fn raw(&self) -> &[u8] {
        self.raw.as_slice()
    }

    pub fn body(&self) -> &[u8] {
        &self.raw[self.body_start..]
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn reset_to_body_start(&mut self) {
        self.pos = self.body_start;
    }

    pub fn get_next_tag(&mut self) -> Result<u32, DataGroupValidationError> {
        if self.pos >= self.raw.len() {
            return Err(DataGroupValidationError::TagNotValid);
        }
        let (tag, width) = decode_tag_prefix(&self.raw[self.pos..])?;
        self.pos = checked_add(self.pos, width)?;
        Ok(tag)
    }

    pub fn get_next_length(&mut self) -> Result<usize, DataGroupValidationError> {
        let (length, width) = decode_definite_length_prefix(&self.raw[self.pos..])?;
        self.pos = checked_add(self.pos, width)?;
        Ok(length)
    }

    pub fn get_next_value(&mut self) -> Result<SensitiveBytes, DataGroupValidationError> {
        // Commit the cursor only after length, bounds and allocation all succeed.
        let (length, width) = decode_definite_length_prefix(&self.raw[self.pos..])?;
        let start = checked_add(self.pos, width)?;
        let end = checked_add(start, length)?;
        let bytes = self
            .raw
            .get(start..end)
            .ok_or(boundary(BerTlvErrorReason::TruncatedValue))?;
        let value = protected_copy(bytes)?;
        self.pos = end;
        Ok(value)
    }

    pub fn hash(&self, hash_algorithm: &str) -> Result<SensitiveBytes, PassportValidationError> {
        calc_hash(&self.raw, hash_algorithm)
    }

    pub fn verify_tag_equals(tag: u32, expected_tag: u32) -> Result<(), DataGroupValidationError> {
        // X.690 8.1.2.1 binds the identifier to the encoded type; check it
        // before a caller interprets the value under that type's schema.
        if tag == expected_tag {
            Ok(())
        } else {
            Err(DataGroupValidationError::UnexpectedTag {
                expected: expected_tag,
                actual: tag,
            })
        }
    }

    pub fn verify_tag_one_of(
        tag: u32,
        expected_tags: &[u32],
    ) -> Result<(), DataGroupValidationError> {
        let first = expected_tags
            .first()
            .ok_or(boundary(BerTlvErrorReason::EmptyExpectedTags))?;
        if expected_tags.contains(&tag) {
            Ok(())
        } else {
            Err(DataGroupValidationError::UnexpectedTag {
                expected: *first,
                actual: tag,
            })
        }
    }
}
