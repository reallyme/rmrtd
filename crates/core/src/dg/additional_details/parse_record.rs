// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{DetailDate, DetailFamily, DetailTag, PersonalizationTimestamp, names, text};
use crate::dg::encoding::LdsEncode;
use crate::errors::{DataGroupValidationError, DetailErrorReason};
use crate::memory::{SensitiveBytes, SensitiveText};
use crate::parsing::ber_tlv::{decode_tag_prefix, parse_tlv_children, parse_tlv_exact};

// Local resource ceilings; normative text bounds are defined by tables 72/74.
pub(super) const MAX_DETAIL_INPUT: usize = 4 * 1024 * 1024;
pub(super) const MAX_IMAGE_BYTES: usize = 1024 * 1024;
/// Opaque protected image evidence. No decoder or image-format validation is implied.
#[derive(Clone)]
pub struct UnverifiedImage {
    bytes: SensitiveBytes,
}
impl UnverifiedImage {
    /// Inspect framing and supported headers; entropy/pixel decoding stays separate.
    pub fn inspect(
        &self,
        policy: crate::models::image_inspection::ImageInspectionPolicy,
    ) -> Result<
        crate::models::image_inspection::ImageInspection,
        crate::errors::DisplayedImageErrorReason,
    > {
        crate::models::image_inspection::inspect_image(&self.bytes, policy)
    }

    pub fn bytes(&self) -> &SensitiveBytes {
        &self.bytes
    }
}
impl zeroize::ZeroizeOnDrop for UnverifiedImage {}
#[derive(Clone)]
pub(super) enum Value {
    Text(SensitiveText),
    List(Vec<SensitiveText>),
    Date(DetailDate),
    Time(PersonalizationTimestamp),
    Image(UnverifiedImage),
}
#[derive(Clone)]
pub(super) struct Field {
    pub tag: DetailTag,
    pub value: Value,
    pub joined: Option<SensitiveText>,
}
/// Validated field metadata plus independent zeroizing owners for every projection.
#[derive(Clone)]
pub struct AdditionalDetails {
    pub(super) family: DetailFamily,
    pub(super) fields: Vec<Field>,
    raw: SensitiveBytes,
    payload_length: usize,
}
impl AdditionalDetails {
    pub(crate) fn parse(
        input: &[u8],
        family: DetailFamily,
    ) -> Result<Self, DataGroupValidationError> {
        if input.len() > MAX_DETAIL_INPUT {
            return Err(DetailErrorReason::PayloadTooLarge.into());
        }
        let root = parse_tlv_exact(input)?;
        if root.tag != family.wire_tag() {
            return Err(DataGroupValidationError::UnexpectedTag {
                expected: family.wire_tag(),
                actual: root.tag,
            });
        }
        let children = parse_tlv_children(root.value)?;
        let declarations =
            children
                .first()
                .ok_or(DataGroupValidationError::MissingRequiredChildTag(
                    super::TAG_LIST_TAG,
                ))?;
        if declarations.tag != super::TAG_LIST_TAG {
            return Err(DataGroupValidationError::UnexpectedTag {
                expected: super::TAG_LIST_TAG,
                actual: declarations.tag,
            });
        }
        let tags = declarations_for(declarations.value, family)?;
        if children.len().checked_sub(1) != Some(tags.len()) {
            return Err(DetailErrorReason::FieldCount.into());
        }
        let mut fields = Vec::new();
        fields
            .try_reserve_exact(tags.len())
            .map_err(|_| DetailErrorReason::AllocationFailed)?;
        // Part 10, 4.7.11/4.7.12: the first tag list declares exactly the fields.
        // A container may replace only its matching repeated-name declaration.
        for (tag, child) in tags.into_iter().zip(children.iter().skip(1)) {
            if tag.is_names() && child.tag == tag.wire_tag() {
                return Err(DetailErrorReason::NameContainerRequired.into());
            }
            if child.tag == super::NAMES_CONTAINER_TAG && !tag.is_names() {
                return Err(DetailErrorReason::UnexpectedContainer.into());
            }
            let expected = if tag.is_names() {
                super::NAMES_CONTAINER_TAG
            } else {
                tag.wire_tag()
            };
            if child.tag != expected {
                return Err(DetailErrorReason::FieldOrder.into());
            }
            let value = if tag.is_names() {
                Value::List(names::parse(child.value, tag)?)
            } else if tag.is_list() {
                Value::List(text::list(child.value, tag.text_limit())?)
            } else if tag.is_image() {
                if child.value.len() > MAX_IMAGE_BYTES {
                    return Err(DetailErrorReason::BinaryTooLarge.into());
                }
                Value::Image(UnverifiedImage {
                    bytes: text::protected_bytes(child.value)?,
                })
            } else {
                match tag {
                    DetailTag::BirthDate | DetailTag::IssueDate => {
                        Value::Date(DetailDate::parse(child.value, tag == DetailTag::BirthDate)?)
                    }
                    DetailTag::PersonalizationTime => {
                        Value::Time(PersonalizationTimestamp::parse(child.value)?)
                    }
                    DetailTag::FullName => Value::Text(text::name(child.value)?),
                    DetailTag::Telephone => Value::Text(text::telephone(child.value)?),
                    _ => Value::Text(text::decode(child.value, tag.text_limit())?),
                }
            };
            let joined = if let Value::List(items) = &value {
                Some(text::joined(items)?)
            } else {
                None
            };
            fields.push(Field { tag, value, joined });
        }
        // Doc 9303-10 §4.7.11 and Appendix A.5 allow independent DG11
        // fields. TAG/TRIP/5 endorsed the Amendment 2 correction to Table 72.
        Ok(Self {
            family,
            fields,
            raw: text::protected_bytes(input)?,
            payload_length: root.value.len(),
        })
    }
    pub fn family(&self) -> DetailFamily {
        self.family
    }
    pub fn payload_length(&self) -> usize {
        self.payload_length
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn tags(&self) -> impl Iterator<Item = DetailTag> + '_ {
        self.fields.iter().map(|field| field.tag)
    }
    fn field(&self, tag: DetailTag) -> Option<&Field> {
        self.fields.iter().find(|field| field.tag == tag)
    }
    pub fn text(&self, tag: DetailTag) -> Option<&SensitiveText> {
        let field = self.field(tag)?;
        match &field.value {
            Value::Text(text) => Some(text),
            Value::Date(date) => Some(date.text()),
            Value::Time(time) => Some(time.text()),
            Value::List(_) => field.joined.as_ref(),
            Value::Image(_) => None,
        }
    }
    pub fn list(&self, tag: DetailTag) -> Option<&[SensitiveText]> {
        match &self.field(tag)?.value {
            Value::List(value) => Some(value),
            _ => None,
        }
    }
    pub fn date(&self, tag: DetailTag) -> Option<&DetailDate> {
        match &self.field(tag)?.value {
            Value::Date(date) => Some(date),
            _ => None,
        }
    }
    pub fn personalization_time(&self) -> Option<&PersonalizationTimestamp> {
        match &self.field(DetailTag::PersonalizationTime)?.value {
            Value::Time(time) => Some(time),
            _ => None,
        }
    }
    pub fn image(&self, tag: DetailTag) -> Option<&UnverifiedImage> {
        match &self.field(tag)?.value {
            Value::Image(image) => Some(image),
            _ => None,
        }
    }
}
fn declarations_for(
    value: &[u8],
    family: DetailFamily,
) -> Result<Vec<DetailTag>, DataGroupValidationError> {
    let mut offset = 0_usize;
    let mut tags = Vec::new();
    let max = match family {
        DetailFamily::Personal => DetailTag::PERSONAL.len(),
        DetailFamily::Document => DetailTag::DOCUMENT.len(),
    };
    while offset < value.len() {
        let (wire, width) = decode_tag_prefix(&value[offset..])?;
        let tag = DetailTag::from_wire(family, wire)?;
        if tags.contains(&tag) {
            return Err(DetailErrorReason::DuplicateField.into());
        }
        if tags.len() >= max {
            return Err(DetailErrorReason::FieldCount.into());
        }
        tags.try_reserve(1)
            .map_err(|_| DetailErrorReason::AllocationFailed)?;
        tags.push(tag);
        offset = offset
            .checked_add(width)
            .ok_or(DetailErrorReason::ArithmeticOverflow)?;
    }
    Ok(tags)
}
impl LdsEncode for AdditionalDetails {
    type Error = DataGroupValidationError;
    fn encode_lds(&self) -> Result<SensitiveBytes, Self::Error> {
        Ok(text::protected_bytes(&self.raw)?)
    }
}
impl zeroize::ZeroizeOnDrop for AdditionalDetails {}
impl std::fmt::Debug for AdditionalDetails {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AdditionalDetails([REDACTED])")
    }
}
impl std::fmt::Debug for UnverifiedImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UnverifiedImage([REDACTED])")
    }
}
