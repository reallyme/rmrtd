// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::dg::{com, dg1, dg2, dg3, dg4, dg5, dg6, dg7, dg11, dg12, dg14, dg15};
use crate::errors::{DataGroupId, DataGroupValidationError};
use crate::parsing::ber_tlv::validate_nested_tlv_der_like;
use crate::sod::validation as sod;

const GENERAL_LDS_MAX_NESTING_DEPTH: usize = 12;
const DG14_MAX_NESTING_DEPTH: usize = 12;
const SOD_MAX_NESTING_DEPTH: usize = 16;

#[derive(Debug, Clone)]
pub enum DataGroupValidationResult {
    Com(com::ComValidation),
    Dg1(dg1::Dg1Validation),
    Dg2(dg2::Dg2Validation),
    Dg3(dg3::Dg3Validation),
    Dg4(dg4::Dg4Validation),
    Dg11(Box<dg11::Dg11Validation>),
    Dg12(Box<dg12::Dg12Validation>),
    Dg5(dg5::Dg5Validation),
    Dg7(dg7::Dg7Validation),
    Dg14(dg14::Dg14Validation),
    Dg15(Box<dg15::Dg15Validation>),
    Sod(sod::SodValidation),
}

#[derive(Debug, Clone)]
pub struct ParsedDataGroup {
    pub kind: DataGroupId,
    pub result: DataGroupValidationResult,
}

pub fn parse_data_group(data: &[u8]) -> Result<ParsedDataGroup, DataGroupValidationError> {
    if data.is_empty() {
        return Err(DataGroupValidationError::EmptyPayload);
    }

    let kind = DataGroupId::from_tag(data[0])?;
    match kind {
        // These schemas validate their complete bounded structure, including the
        // one-byte repeated-name count, before exposing any protected projection.
        DataGroupId::Dg11 | DataGroupId::Dg12 => {}
        DataGroupId::Dg2 | DataGroupId::Dg3 | DataGroupId::Dg4 => {}
        DataGroupId::Dg5 | DataGroupId::Dg7 => {}
        DataGroupId::Dg6 => {
            dg6::validate_dg6(data)?;
        }
        DataGroupId::Dg14 => validate_nested_tlv_der_like(data, DG14_MAX_NESTING_DEPTH)?,
        DataGroupId::Sod => validate_nested_tlv_der_like(data, SOD_MAX_NESTING_DEPTH)?,
        _ => validate_nested_tlv_der_like(data, GENERAL_LDS_MAX_NESTING_DEPTH)?,
    }

    let result = match kind {
        DataGroupId::Com => DataGroupValidationResult::Com(com::validate_com(data)?),
        DataGroupId::Dg1 => DataGroupValidationResult::Dg1(dg1::validate_dg1(data)?),
        DataGroupId::Dg2 => DataGroupValidationResult::Dg2(dg2::validate_dg2(data)?),
        DataGroupId::Dg3 => DataGroupValidationResult::Dg3(dg3::validate_dg3(data)?),
        DataGroupId::Dg4 => DataGroupValidationResult::Dg4(dg4::validate_dg4(data)?),
        DataGroupId::Dg11 => DataGroupValidationResult::Dg11(Box::new(dg11::validate_dg11(data)?)),
        DataGroupId::Dg12 => DataGroupValidationResult::Dg12(Box::new(dg12::validate_dg12(data)?)),
        DataGroupId::Dg5 => DataGroupValidationResult::Dg5(dg5::validate_dg5(data)?),
        DataGroupId::Dg7 => DataGroupValidationResult::Dg7(dg7::validate_dg7(data)?),
        DataGroupId::Dg14 => DataGroupValidationResult::Dg14(dg14::validate_dg14(data)?),
        DataGroupId::Dg15 => DataGroupValidationResult::Dg15(Box::new(dg15::validate_dg15(data)?)),
        DataGroupId::Sod => DataGroupValidationResult::Sod(sod::validate_sod(data)?),
        _ => return Err(DataGroupValidationError::UnsupportedDataGroup),
    };

    Ok(ParsedDataGroup { kind, result })
}

pub fn data_group_name_by_tag(tag: u8) -> Result<&'static str, DataGroupValidationError> {
    Ok(DataGroupId::from_tag(tag)?.name())
}
