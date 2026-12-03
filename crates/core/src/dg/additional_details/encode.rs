// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    AdditionalDetails, DetailFamily,
    record::{Field, MAX_DETAIL_INPUT, Value},
    text,
};
use crate::dg::encoding::encode_lds_envelope;
use crate::errors::{DataGroupValidationError, DetailErrorReason};
use crate::memory::SensitiveBytes;
use secrecy::ExposeSecret;
use zeroize::Zeroizing;
fn append(output: &mut Vec<u8>, value: &[u8]) -> Result<(), DetailErrorReason> {
    if output
        .len()
        .checked_add(value.len())
        .ok_or(DetailErrorReason::ArithmeticOverflow)?
        > MAX_DETAIL_INPUT
    {
        return Err(DetailErrorReason::PayloadTooLarge);
    }
    output
        .try_reserve(value.len())
        .map_err(|_| DetailErrorReason::AllocationFailed)?;
    output.extend_from_slice(value);
    Ok(())
}
impl AdditionalDetails {
    /// Export normalized text/date/list fields in directory order. Use encode_lds
    /// for exact received SOD hash evidence; this encoder is a distinct capability.
    pub fn encode_normalized(&self) -> Result<SensitiveBytes, DataGroupValidationError> {
        let order = match self.family {
            DetailFamily::Personal => super::DetailTag::PERSONAL.as_slice(),
            DetailFamily::Document => super::DetailTag::DOCUMENT.as_slice(),
        };
        let mut tags = Zeroizing::new(Vec::new());
        for field in order
            .iter()
            .filter_map(|tag| self.fields.iter().find(|field| field.tag == *tag))
        {
            let bytes = field.tag.wire_tag().to_be_bytes();
            append(&mut tags, &bytes[2..])?;
        }
        let mut body = Zeroizing::new(Vec::new());
        append(&mut body, &encode_lds_envelope(super::TAG_LIST_TAG, &tags)?)?;
        for field in order
            .iter()
            .filter_map(|tag| self.fields.iter().find(|field| field.tag == *tag))
        {
            append(&mut body, &encode_field(field)?)?;
        }
        encode_lds_envelope(self.family.wire_tag(), &body)
    }
}
fn encode_field(field: &Field) -> Result<SensitiveBytes, DataGroupValidationError> {
    if field.tag.is_names() {
        if let Value::List(items) = &field.value {
            let count = u8::try_from(items.len()).map_err(|_| DetailErrorReason::CountMismatch)?;
            let mut value = Zeroizing::new(Vec::new());
            append(
                &mut value,
                &encode_lds_envelope(super::NAME_COUNT_TAG, &[count])?,
            )?;
            for item in items {
                append(
                    &mut value,
                    &encode_lds_envelope(field.tag.wire_tag(), item.expose_secret().as_bytes())?,
                )?;
            }
            return encode_lds_envelope(super::NAMES_CONTAINER_TAG, &value);
        }
        return Err(DetailErrorReason::UnexpectedContainer.into());
    }
    let value = match &field.value {
        Value::Text(text) => text::protected_bytes(text.expose_secret().as_bytes())?,
        Value::List(items) => {
            text::protected_bytes(text::joined(items)?.expose_secret().as_bytes())?
        }
        Value::Date(date) => text::protected_bytes(date.text().expose_secret().as_bytes())?,
        Value::Time(time) => text::protected_bytes(time.text().expose_secret().as_bytes())?,
        Value::Image(image) => text::protected_bytes(image.bytes())?,
    };
    encode_lds_envelope(field.tag.wire_tag(), &value)
}
