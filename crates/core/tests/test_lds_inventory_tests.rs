// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::dg::com_version::{LdsVersion, UnicodeVersion};
use rmrtd_core::dg::lds_inventory::{DataGroupSet, EvidenceCoverage};
use rmrtd_core::errors::{DataGroupId, LdsErrorReason};
use rmrtd_core::{ComValidation, validate_com};

#[test]
fn every_nonempty_dg_subset_is_represented_exactly() -> Result<(), LdsErrorReason> {
    let lds = LdsVersion::parse(b"0107")?;
    let unicode = UnicodeVersion::parse(b"040000")?;
    for bits in 1_u16..=u16::MAX {
        let numbers = (1_u8..=16).filter(|number| bits & (1 << (number - 1)) != 0);
        let set = DataGroupSet::from_numbers(numbers)?;
        for number in 1_u8..=16 {
            assert_eq!(
                set.contains(DataGroupId::from_data_group_number(number)?),
                bits & (1 << (number - 1)) != 0
            );
        }
        let tags: Vec<_> = (1_u8..=16)
            .filter_map(|n| DataGroupId::from_data_group_number(n).ok())
            .filter(|id| set.contains(*id))
            .map(DataGroupId::tag)
            .collect();
        let com = ComValidation::new(lds, unicode, &tags)?;
        assert_eq!(com.inventory(), set);
        assert_eq!(validate_com(&com.encode()?), Ok(com));
        assert!(!set.contains(DataGroupId::Com));
        assert!(!set.contains(DataGroupId::Sod));
    }
    Ok(())
}

#[test]
fn inventories_reject_invalid_and_duplicate_entries() {
    assert_eq!(
        DataGroupSet::from_numbers([]),
        Err(LdsErrorReason::EmptyInventory)
    );
    assert_eq!(
        DataGroupSet::from_numbers([1, 1]),
        Err(LdsErrorReason::DuplicateDataGroup)
    );
    for number in [0, 17, 255] {
        assert_eq!(
            DataGroupSet::from_numbers([number]),
            Err(LdsErrorReason::InvalidDataGroupNumber)
        );
    }
    for tag in [0x00, 0x60, 0x77, 0xFF] {
        assert_eq!(
            DataGroupSet::from_tags(&[tag]),
            Err(LdsErrorReason::NotDataGroup)
        );
    }
}

#[test]
fn signed_inventory_is_authoritative_and_evidence_coverage_explicit() -> Result<(), LdsErrorReason>
{
    let all = DataGroupSet::from_numbers([1, 2, 3, 14])?;
    let subset = DataGroupSet::from_numbers([1, 2])?;
    assert_eq!(
        all.validate_evidence(all, subset, EvidenceCoverage::ProvidedSubset),
        Ok(())
    );
    assert_eq!(
        all.validate_evidence(all, all, EvidenceCoverage::Complete),
        Ok(())
    );
    assert_eq!(
        all.validate_evidence(all, subset, EvidenceCoverage::Complete),
        Err(LdsErrorReason::IncompleteEvidence)
    );
    assert_eq!(
        subset.validate_evidence(all, subset, EvidenceCoverage::ProvidedSubset),
        Err(LdsErrorReason::InventoryMismatch)
    );
    assert_eq!(
        all.validate_evidence(subset, subset, EvidenceCoverage::ProvidedSubset),
        Err(LdsErrorReason::InventoryMismatch)
    );
    let unlisted = DataGroupSet::from_numbers([1, 2, 15])?;
    assert_eq!(
        all.validate_evidence(all, unlisted, EvidenceCoverage::ProvidedSubset),
        Err(LdsErrorReason::UnlistedDataGroup)
    );
    Ok(())
}
