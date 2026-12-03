// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::{BerTlvErrorReason, DataGroupValidationError};
use zeroize::ZeroizeOnDrop;

/// Local list policy; concrete record schemas can impose smaller counts.
pub const MAX_OWNED_RECORDS: usize = 64;
/// Ordered records preserve repeats and empty lists. Schemas decide their meaning.
/// Each element carries its own destruction contract; public access is immutable.
pub struct OwnedRecords<T: ZeroizeOnDrop> {
    records: Vec<T>,
}
impl<T: ZeroizeOnDrop> OwnedRecords<T> {
    pub fn collect(records: impl IntoIterator<Item = T>) -> Result<Self, DataGroupValidationError> {
        let mut output = Vec::new();
        for record in records {
            if output.len() >= MAX_OWNED_RECORDS {
                return Err(DataGroupValidationError::BerTlv(
                    BerTlvErrorReason::TooManyChildren,
                ));
            }
            output.try_reserve(1).map_err(|_| {
                DataGroupValidationError::BerTlv(BerTlvErrorReason::AllocationFailed)
            })?;
            output.push(record);
        }
        Ok(Self { records: output })
    }
    pub fn as_slice(&self) -> &[T] {
        &self.records
    }
    pub fn len(&self) -> usize {
        self.records.len()
    }
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}
impl<T: ZeroizeOnDrop> ZeroizeOnDrop for OwnedRecords<T> {}
impl<T: ZeroizeOnDrop> std::fmt::Debug for OwnedRecords<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnedRecords([REDACTED])")
    }
}
