// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::passport::{DataGroupValidationError, LdsErrorReason};
use std::fmt::{Display, Formatter};

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DataGroupId {
    Com = 0x60,
    Dg1 = 0x61,
    Dg2 = 0x75,
    Dg3 = 0x63,
    Dg4 = 0x76,
    Dg5 = 0x65,
    Dg6 = 0x66,
    Dg7 = 0x67,
    Dg8 = 0x68,
    Dg9 = 0x69,
    Dg10 = 0x6A,
    Dg11 = 0x6B,
    Dg12 = 0x6C,
    Dg13 = 0x6D,
    Dg14 = 0x6E,
    Dg15 = 0x6F,
    Dg16 = 0x70,
    Sod = 0x77,
    Unknown = 0x00,
}

impl DataGroupId {
    /// Identity is scoped to the selected LDS1 application, not the master file.
    /// ICAO Doc 9303 Part 10, section 4.7, Table 38 assigns these identifiers.
    pub fn from_data_group_number(number: u8) -> Result<Self, LdsErrorReason> {
        const GROUPS: [DataGroupId; 16] = [
            DataGroupId::Dg1,
            DataGroupId::Dg2,
            DataGroupId::Dg3,
            DataGroupId::Dg4,
            DataGroupId::Dg5,
            DataGroupId::Dg6,
            DataGroupId::Dg7,
            DataGroupId::Dg8,
            DataGroupId::Dg9,
            DataGroupId::Dg10,
            DataGroupId::Dg11,
            DataGroupId::Dg12,
            DataGroupId::Dg13,
            DataGroupId::Dg14,
            DataGroupId::Dg15,
            DataGroupId::Dg16,
        ];
        let index = number
            .checked_sub(1)
            .ok_or(LdsErrorReason::InvalidDataGroupNumber)?;
        GROUPS
            .get(usize::from(index))
            .copied()
            .ok_or(LdsErrorReason::InvalidDataGroupNumber)
    }

    pub fn data_group_number(self) -> Option<u8> {
        match self.short_file_id() {
            Some(number @ 1..=16) => Some(number),
            _ => None,
        }
    }

    pub fn short_file_id(self) -> Option<u8> {
        self.file_id_tag().map(|[_, low]| low)
    }

    pub fn from_short_file_id(sfi: u8) -> Result<Self, LdsErrorReason> {
        match sfi {
            0x1E => Ok(Self::Com),
            0x1D => Ok(Self::Sod),
            1..=16 => Self::from_data_group_number(sfi),
            _ => Err(LdsErrorReason::InvalidShortFileIdentifier),
        }
    }

    pub fn from_file_id(fid: u16) -> Result<Self, LdsErrorReason> {
        let [high, low] = fid.to_be_bytes();
        if high != 0x01 {
            return Err(LdsErrorReason::InvalidFileIdentifier);
        }
        Self::from_short_file_id(low).map_err(|_| LdsErrorReason::InvalidFileIdentifier)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Com => "COM",
            Self::Dg1 => "DG1",
            Self::Dg2 => "DG2",
            Self::Dg3 => "DG3",
            Self::Dg4 => "DG4",
            Self::Dg5 => "DG5",
            Self::Dg6 => "DG6",
            Self::Dg7 => "DG7",
            Self::Dg8 => "DG8",
            Self::Dg9 => "DG9",
            Self::Dg10 => "DG10",
            Self::Dg11 => "DG11",
            Self::Dg12 => "DG12",
            Self::Dg13 => "DG13",
            Self::Dg14 => "DG14",
            Self::Dg15 => "DG15",
            Self::Dg16 => "DG16",
            Self::Sod => "SOD",
            Self::Unknown => "Unknown",
        }
    }

    pub fn from_name(name: &str) -> Self {
        match name {
            "COM" => Self::Com,
            "DG1" => Self::Dg1,
            "DG2" => Self::Dg2,
            "DG3" => Self::Dg3,
            "DG4" => Self::Dg4,
            "DG5" => Self::Dg5,
            "DG6" => Self::Dg6,
            "DG7" => Self::Dg7,
            "DG8" => Self::Dg8,
            "DG9" => Self::Dg9,
            "DG10" => Self::Dg10,
            "DG11" => Self::Dg11,
            "DG12" => Self::Dg12,
            "DG13" => Self::Dg13,
            "DG14" => Self::Dg14,
            "DG15" => Self::Dg15,
            "DG16" => Self::Dg16,
            "SOD" => Self::Sod,
            _ => Self::Unknown,
        }
    }

    pub fn file_id_tag(self) -> Option<[u8; 2]> {
        match self {
            Self::Com => Some([0x01, 0x1E]),
            Self::Dg1 => Some([0x01, 0x01]),
            Self::Dg2 => Some([0x01, 0x02]),
            Self::Dg3 => Some([0x01, 0x03]),
            Self::Dg4 => Some([0x01, 0x04]),
            Self::Dg5 => Some([0x01, 0x05]),
            Self::Dg6 => Some([0x01, 0x06]),
            Self::Dg7 => Some([0x01, 0x07]),
            Self::Dg8 => Some([0x01, 0x08]),
            Self::Dg9 => Some([0x01, 0x09]),
            Self::Dg10 => Some([0x01, 0x0A]),
            Self::Dg11 => Some([0x01, 0x0B]),
            Self::Dg12 => Some([0x01, 0x0C]),
            Self::Dg13 => Some([0x01, 0x0D]),
            Self::Dg14 => Some([0x01, 0x0E]),
            Self::Dg15 => Some([0x01, 0x0F]),
            Self::Dg16 => Some([0x01, 0x10]),
            Self::Sod => Some([0x01, 0x1D]),
            Self::Unknown => None,
        }
    }

    pub fn tag(self) -> u8 {
        match self {
            Self::Com => 0x60,
            Self::Dg1 => 0x61,
            Self::Dg2 => 0x75,
            Self::Dg3 => 0x63,
            Self::Dg4 => 0x76,
            Self::Dg5 => 0x65,
            Self::Dg6 => 0x66,
            Self::Dg7 => 0x67,
            Self::Dg8 => 0x68,
            Self::Dg9 => 0x69,
            Self::Dg10 => 0x6A,
            Self::Dg11 => 0x6B,
            Self::Dg12 => 0x6C,
            Self::Dg13 => 0x6D,
            Self::Dg14 => 0x6E,
            Self::Dg15 => 0x6F,
            Self::Dg16 => 0x70,
            Self::Sod => 0x77,
            Self::Unknown => 0x00,
        }
    }

    pub fn from_tag(tag: u8) -> Result<Self, DataGroupValidationError> {
        match tag {
            0x60 => Ok(Self::Com),
            0x61 => Ok(Self::Dg1),
            0x75 => Ok(Self::Dg2),
            0x63 => Ok(Self::Dg3),
            0x76 => Ok(Self::Dg4),
            0x65 => Ok(Self::Dg5),
            0x66 => Ok(Self::Dg6),
            0x67 => Ok(Self::Dg7),
            0x68 => Ok(Self::Dg8),
            0x69 => Ok(Self::Dg9),
            0x6A => Ok(Self::Dg10),
            0x6B => Ok(Self::Dg11),
            0x6C => Ok(Self::Dg12),
            0x6D => Ok(Self::Dg13),
            0x6E => Ok(Self::Dg14),
            0x6F => Ok(Self::Dg15),
            0x70 => Ok(Self::Dg16),
            0x77 => Ok(Self::Sod),
            _ => Err(DataGroupValidationError::UnknownTag(u32::from(tag))),
        }
    }
}

impl Display for DataGroupId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}
