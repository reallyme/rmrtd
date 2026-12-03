// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::com_version::{LdsVersion, UnicodeVersion};
use super::lds_inventory::DataGroupSet;
use crate::errors::{DataGroupId, DataGroupValidationError, LdsErrorReason};
use crate::parsing::ber_tlv::{parse_tlv_exact, parse_tlv_prefix};

pub const COM_TAG: u32 = 0x60;
const LDS_VERSION_TAG: u32 = 0x5F01;
const UNICODE_VERSION_TAG: u32 = 0x5F36;
const DG_TAG_LIST_TAG: u32 = 0x5C;
const COM_FIXED_CONTENT_LENGTH: usize = 18;

/// Non-sensitive, validated application metadata. Fields are private to retain invariants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComValidation {
    version: LdsVersion,
    unicode_version: UnicodeVersion,
    data_group_tags: Vec<u8>,
    inventory: DataGroupSet,
}

impl ComValidation {
    pub fn new(
        version: LdsVersion,
        unicode_version: UnicodeVersion,
        tags: &[u8],
    ) -> Result<Self, LdsErrorReason> {
        let inventory = DataGroupSet::from_tags(tags)?;
        Ok(Self {
            version,
            unicode_version,
            data_group_tags: tags.to_vec(),
            inventory,
        })
    }

    pub fn version(&self) -> LdsVersion {
        self.version
    }
    pub fn unicode_version(&self) -> UnicodeVersion {
        self.unicode_version
    }
    pub fn data_group_tags_raw(&self) -> &[u8] {
        &self.data_group_tags
    }
    pub fn inventory(&self) -> DataGroupSet {
        self.inventory
    }

    pub fn data_groups_present(&self) -> impl Iterator<Item = DataGroupId> + '_ {
        self.data_group_tags
            .iter()
            .filter_map(|tag| DataGroupId::from_tag(*tag).ok())
    }

    /// Preserve caller order and make repeated insertion idempotent.
    pub fn insert_data_group(&mut self, id: DataGroupId) -> Result<(), LdsErrorReason> {
        if id.data_group_number().is_none() {
            return Err(LdsErrorReason::NotDataGroup);
        }
        if !self.inventory.contains(id) {
            self.inventory.insert(id)?;
            self.data_group_tags.push(id.tag());
        }
        Ok(())
    }

    /// Content excludes the outer COM tag and length octets.
    pub fn content_length(&self) -> Result<usize, LdsErrorReason> {
        COM_FIXED_CONTENT_LENGTH
            .checked_add(self.data_group_tags.len())
            .ok_or(LdsErrorReason::ArithmeticOverflow)
    }

    pub fn encode(&self) -> Result<Vec<u8>, LdsErrorReason> {
        // Table 35's fixed fields plus at most sixteen single-octet DG tags fit
        // short-form lengths; no unbounded allocation depends on received lengths.
        let body_len = self.content_length()?;
        let wire_len = body_len
            .checked_add(2)
            .ok_or(LdsErrorReason::ArithmeticOverflow)?;
        let body_length = u8::try_from(body_len).map_err(|_| LdsErrorReason::ArithmeticOverflow)?;
        let tags_length = u8::try_from(self.data_group_tags.len())
            .map_err(|_| LdsErrorReason::ArithmeticOverflow)?;
        let mut result = Vec::with_capacity(wire_len);
        result.extend_from_slice(&[0x60, body_length, 0x5F, 0x01, 4]);
        result.extend_from_slice(self.version.encoded());
        result.extend_from_slice(&[0x5F, 0x36, 6]);
        result.extend_from_slice(self.unicode_version.encoded());
        result.extend_from_slice(&[0x5C, tags_length]);
        result.extend_from_slice(&self.data_group_tags);
        Ok(result)
    }
}

pub fn validate_com(bytes: &[u8]) -> Result<ComValidation, DataGroupValidationError> {
    let root = parse_tlv_exact(bytes)?;
    verify_tag(root.tag, COM_TAG)?;
    let mut fields = root.value;
    // Supported COM profile follows Doc 9303 Part 10 §4.6.1 Table 35 field order.
    let version = LdsVersion::parse(take_field(&mut fields, LDS_VERSION_TAG)?)?;
    let unicode = UnicodeVersion::parse(take_field(&mut fields, UNICODE_VERSION_TAG)?)?;
    let tags = take_field(&mut fields, DG_TAG_LIST_TAG)?;
    if !fields.is_empty() {
        return Err(LdsErrorReason::TrailingField.into());
    }
    Ok(ComValidation::new(version, unicode, tags)?)
}

fn take_field<'a>(
    remaining: &mut &'a [u8],
    expected: u32,
) -> Result<&'a [u8], DataGroupValidationError> {
    if remaining.is_empty() {
        return Err(DataGroupValidationError::MissingRequiredChildTag(expected));
    }
    let (field, consumed) = parse_tlv_prefix(remaining)?;
    verify_tag(field.tag, expected)?;
    *remaining = remaining
        .get(consumed..)
        .ok_or(LdsErrorReason::ArithmeticOverflow)?;
    Ok(field.value)
}

fn verify_tag(actual: u32, expected: u32) -> Result<(), DataGroupValidationError> {
    if actual != expected {
        return Err(DataGroupValidationError::UnexpectedTag { expected, actual });
    }
    Ok(())
}
