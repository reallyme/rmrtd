// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::{DataGroupId, LdsErrorReason};

/// A duplicate-free set of DG1–DG16; COM and SOD are not data groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataGroupSet(u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceCoverage {
    ProvidedSubset,
    Complete,
}

impl DataGroupSet {
    pub fn from_numbers(numbers: impl IntoIterator<Item = u8>) -> Result<Self, LdsErrorReason> {
        let mut result = Self(0);
        for number in numbers {
            result.insert(DataGroupId::from_data_group_number(number)?)?;
        }
        if result.0 == 0 {
            return Err(LdsErrorReason::EmptyInventory);
        }
        Ok(result)
    }

    pub fn from_tags(tags: &[u8]) -> Result<Self, LdsErrorReason> {
        if tags.len() > 16 {
            return Err(LdsErrorReason::InventoryTooLarge);
        }
        let mut result = Self(0);
        for tag in tags {
            let id = DataGroupId::from_tag(*tag).map_err(|_| LdsErrorReason::NotDataGroup)?;
            result.insert(id)?;
        }
        if result.0 == 0 {
            return Err(LdsErrorReason::EmptyInventory);
        }
        Ok(result)
    }

    pub fn contains(self, id: DataGroupId) -> bool {
        id.data_group_number()
            .and_then(|number| number.checked_sub(1))
            .and_then(|shift| 1_u16.checked_shl(u32::from(shift)))
            .map(|bit| self.0 & bit != 0)
            .unwrap_or(false)
    }

    pub(crate) fn insert(&mut self, id: DataGroupId) -> Result<(), LdsErrorReason> {
        let shift = id
            .data_group_number()
            .ok_or(LdsErrorReason::NotDataGroup)?
            .checked_sub(1)
            .ok_or(LdsErrorReason::ArithmeticOverflow)?;
        let bit = 1_u16
            .checked_shl(u32::from(shift))
            .ok_or(LdsErrorReason::ArithmeticOverflow)?;
        if self.0 & bit != 0 {
            return Err(LdsErrorReason::DuplicateDataGroup);
        }
        self.0 |= bit;
        Ok(())
    }

    /// Requires an already authenticated SOD inventory to support an authenticity decision.
    pub fn validate_evidence(
        self,
        signed_inventory: Self,
        provided: Self,
        coverage: EvidenceCoverage,
    ) -> Result<(), LdsErrorReason> {
        // Local consistency policy: COM is unsigned. Doc 9303 Part 10 §§4.6.1–4.6.2
        // assigns authentication to SOD, so agreement cannot replace signature/trust checks.
        if self != signed_inventory {
            return Err(LdsErrorReason::InventoryMismatch);
        }
        if provided.0 & !signed_inventory.0 != 0 {
            return Err(LdsErrorReason::UnlistedDataGroup);
        }
        if coverage == EvidenceCoverage::Complete && provided != signed_inventory {
            return Err(LdsErrorReason::IncompleteEvidence);
        }
        Ok(())
    }
}
