// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::errors::{DataGroupId, LdsErrorReason};

// Independent Doc 9303 Part 10 Table 38 values, deliberately in DG-number order.
const TAGS: [u8; 16] = [
    0x61, 0x75, 0x63, 0x76, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F, 0x70,
];

#[test]
fn all_data_group_numbers_and_wire_tags() -> Result<(), LdsErrorReason> {
    for number in u8::MIN..=u8::MAX {
        let mapped = DataGroupId::from_data_group_number(number);
        if (1..=16).contains(&number) {
            let id = mapped?;
            assert_eq!(id.tag(), TAGS[usize::from(number - 1)]);
            assert_eq!(id.data_group_number(), Some(number));
            assert_eq!(DataGroupId::from_tag(id.tag()), Ok(id));
            assert_eq!(id.short_file_id(), Some(number));
            assert_eq!(DataGroupId::from_name(id.name()), id);
        } else {
            assert_eq!(mapped, Err(LdsErrorReason::InvalidDataGroupNumber));
        }
    }
    for tag in u8::MIN..=u8::MAX {
        let mapped = DataGroupId::from_tag(tag);
        assert_eq!(
            mapped.is_ok(),
            TAGS.contains(&tag) || [0x60, 0x77].contains(&tag)
        );
    }
    Ok(())
}

#[test]
fn exhaustive_fid_and_sfi_domains() -> Result<(), LdsErrorReason> {
    for fid in u16::MIN..=u16::MAX {
        let expected = (0x0101..=0x0110).contains(&fid) || [0x011D, 0x011E].contains(&fid);
        let mapped = DataGroupId::from_file_id(fid);
        assert_eq!(mapped.is_ok(), expected, "FID {fid:04x}");
        if expected {
            assert_eq!(mapped?.file_id_tag(), Some(fid.to_be_bytes()));
        } else {
            assert_eq!(mapped, Err(LdsErrorReason::InvalidFileIdentifier));
        }
    }
    for sfi in u8::MIN..=u8::MAX {
        let mapped = DataGroupId::from_short_file_id(sfi);
        if (1..=16).contains(&sfi) || [0x1D, 0x1E].contains(&sfi) {
            assert_eq!(mapped?.short_file_id(), Some(sfi));
        } else {
            assert_eq!(mapped, Err(LdsErrorReason::InvalidShortFileIdentifier));
        }
    }
    assert_eq!(DataGroupId::Com.data_group_number(), None);
    assert_eq!(DataGroupId::Sod.data_group_number(), None);
    assert_eq!(DataGroupId::Unknown.file_id_tag(), None);
    Ok(())
}
