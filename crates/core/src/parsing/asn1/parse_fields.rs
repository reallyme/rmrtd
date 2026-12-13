// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{Asn1Error, Asn1ErrorReason, DerValue, Tag, TagClass};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownFieldPolicy {
    Reject,
    Preserve,
}
/// Immutable wire-order fields. Identity includes class and number, independently of form.
pub struct TaggedFields<'a> {
    fields: Vec<DerValue<'a>>,
}
impl<'a> TaggedFields<'a> {
    pub fn parse(
        sequence: DerValue<'a>,
        allowed: &[Tag],
        unknown: UnknownFieldPolicy,
    ) -> Result<Self, Asn1Error> {
        if allowed.len() > crate::parsing::ber_tlv::MAX_TLV_CHILDREN
            || allowed.iter().enumerate().any(|(index, tag)| {
                tag.class() == TagClass::Universal
                    || allowed[..index]
                        .iter()
                        .any(|other| tag.same_identity(*other))
            })
        {
            return Err(Asn1Error(Asn1ErrorReason::InvalidPolicy));
        }
        let fields = sequence.sequence()?;
        for (index, field) in fields.iter().enumerate() {
            if field.tag().class() == TagClass::Universal {
                return Err(Asn1Error(Asn1ErrorReason::UntaggedField));
            }
            if fields[..index]
                .iter()
                .any(|other| other.tag().same_identity(field.tag()))
            {
                return Err(Asn1Error(Asn1ErrorReason::DuplicateTag));
            }
            if let Some(expected) = allowed.iter().find(|tag| tag.same_identity(field.tag())) {
                field.expect_tag(*expected)?;
            } else if unknown == UnknownFieldPolicy::Reject {
                return Err(Asn1Error(Asn1ErrorReason::UnknownField));
            }
        }
        Ok(Self { fields })
    }
    pub fn fields(&self) -> &[DerValue<'a>] {
        &self.fields
    }
    pub fn get(&self, tag: Tag) -> Option<DerValue<'a>> {
        self.fields.iter().copied().find(|field| field.tag() == tag)
    }
}
impl std::fmt::Debug for TaggedFields<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TaggedFields([REDACTED])")
    }
}
