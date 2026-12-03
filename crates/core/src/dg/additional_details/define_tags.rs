// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::DetailErrorReason;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetailFamily {
    Personal,
    Document,
}
impl DetailFamily {
    pub fn wire_tag(self) -> u32 {
        match self {
            Self::Personal => 0x6b,
            Self::Document => 0x6c,
        }
    }
}
/// Field identity, independent of display strings or a received tag-list alias.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetailTag {
    FullName,
    OtherNames,
    PersonalNumber,
    BirthDate,
    PlaceOfBirth,
    Address,
    Telephone,
    Profession,
    Title,
    PersonalSummary,
    ProofOfCitizenship,
    OtherDocuments,
    Custody,
    IssuingAuthority,
    IssueDate,
    OtherPersons,
    Endorsements,
    TaxRequirements,
    FrontImage,
    RearImage,
    PersonalizationTime,
    PersonalizationSerial,
}
impl DetailTag {
    pub const PERSONAL: [Self; 13] = [
        Self::FullName,
        Self::OtherNames,
        Self::PersonalNumber,
        Self::BirthDate,
        Self::PlaceOfBirth,
        Self::Address,
        Self::Telephone,
        Self::Profession,
        Self::Title,
        Self::PersonalSummary,
        Self::ProofOfCitizenship,
        Self::OtherDocuments,
        Self::Custody,
    ];
    pub const DOCUMENT: [Self; 9] = [
        Self::IssuingAuthority,
        Self::IssueDate,
        Self::OtherPersons,
        Self::Endorsements,
        Self::TaxRequirements,
        Self::FrontImage,
        Self::RearImage,
        Self::PersonalizationTime,
        Self::PersonalizationSerial,
    ];
    pub fn wire_tag(self) -> u32 {
        match self {
            Self::FullName => 0x5f0e,
            Self::OtherNames => 0x5f0f,
            Self::PersonalNumber => 0x5f10,
            Self::BirthDate => 0x5f2b,
            Self::PlaceOfBirth => 0x5f11,
            Self::Address => 0x5f42,
            Self::Telephone => 0x5f12,
            Self::Profession => 0x5f13,
            Self::Title => 0x5f14,
            Self::PersonalSummary => 0x5f15,
            Self::ProofOfCitizenship => 0x5f16,
            Self::OtherDocuments => 0x5f17,
            Self::Custody => 0x5f18,
            Self::IssuingAuthority => 0x5f19,
            Self::IssueDate => 0x5f26,
            Self::OtherPersons => 0x5f1a,
            Self::Endorsements => 0x5f1b,
            Self::TaxRequirements => 0x5f1c,
            Self::FrontImage => 0x5f1d,
            Self::RearImage => 0x5f1e,
            Self::PersonalizationTime => 0x5f55,
            Self::PersonalizationSerial => 0x5f56,
        }
    }
    pub fn from_wire(family: DetailFamily, tag: u32) -> Result<Self, DetailErrorReason> {
        let options = match family {
            DetailFamily::Personal => Self::PERSONAL.as_slice(),
            DetailFamily::Document => Self::DOCUMENT.as_slice(),
        };
        options
            .iter()
            .find(|field| {
                field.wire_tag() == tag || tag == super::NAMES_CONTAINER_TAG && field.is_names()
            })
            .copied()
            .ok_or(DetailErrorReason::UnknownField)
    }
    pub(super) fn is_names(self) -> bool {
        matches!(self, Self::OtherNames | Self::OtherPersons)
    }
    pub(super) fn is_list(self) -> bool {
        matches!(
            self,
            Self::PlaceOfBirth | Self::Address | Self::OtherDocuments
        )
    }
    pub(super) fn is_image(self) -> bool {
        matches!(
            self,
            Self::ProofOfCitizenship | Self::FrontImage | Self::RearImage
        )
    }
    pub(super) fn text_limit(self) -> usize {
        if self == Self::Custody { 999 } else { 99 }
    }
}
