// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::dg::additional_details::{AdditionalDetails, DetailFamily, DetailTag};
use crate::dg::encoding::LdsEncode;
use crate::errors::DataGroupValidationError;
use crate::memory::{SensitiveBytes, SensitiveText};
pub const DG11_TAG: u32 = 0x6b;
/// Protected clones retain independent owners; construction always validates wire bytes.
#[derive(Clone)]
pub struct Dg11Validation {
    details: AdditionalDetails,
}
impl Dg11Validation {
    pub fn details(&self) -> &AdditionalDetails {
        &self.details
    }
    pub fn payload_length(&self) -> usize {
        self.details.payload_length()
    }
    pub fn expose_secret_full_name(&self) -> Option<&SensitiveText> {
        self.details.text(DetailTag::FullName)
    }
    pub fn expose_secret_personal_number(&self) -> Option<&SensitiveText> {
        self.details.text(DetailTag::PersonalNumber)
    }
    pub fn expose_secret_date_of_birth(&self) -> Option<&SensitiveText> {
        self.details.text(DetailTag::BirthDate)
    }
    pub fn expose_secret_place_of_birth(&self) -> Option<&SensitiveText> {
        self.details.text(DetailTag::PlaceOfBirth)
    }
    pub fn expose_secret_address(&self) -> Option<&SensitiveText> {
        self.details.text(DetailTag::Address)
    }
    pub fn expose_secret_telephone(&self) -> Option<&SensitiveText> {
        self.details.text(DetailTag::Telephone)
    }
    pub fn expose_secret_profession(&self) -> Option<&SensitiveText> {
        self.details.text(DetailTag::Profession)
    }
    pub fn expose_secret_title(&self) -> Option<&SensitiveText> {
        self.details.text(DetailTag::Title)
    }
    pub fn expose_secret_personal_summary(&self) -> Option<&SensitiveText> {
        self.details.text(DetailTag::PersonalSummary)
    }
    pub fn expose_secret_td_numbers(&self) -> Option<&SensitiveText> {
        self.details.text(DetailTag::OtherDocuments)
    }
    pub fn expose_secret_custody_info(&self) -> Option<&SensitiveText> {
        self.details.text(DetailTag::Custody)
    }
    pub fn expose_secret_other_names(&self) -> Option<&[SensitiveText]> {
        self.details.list(DetailTag::OtherNames)
    }
    pub fn expose_secret_place_of_birth_list(&self) -> Option<&[SensitiveText]> {
        self.details.list(DetailTag::PlaceOfBirth)
    }
    pub fn expose_secret_address_list(&self) -> Option<&[SensitiveText]> {
        self.details.list(DetailTag::Address)
    }
    pub fn expose_secret_td_numbers_list(&self) -> Option<&[SensitiveText]> {
        self.details.list(DetailTag::OtherDocuments)
    }
    /// Unverified image bytes; image decoding is a separate validation boundary.
    pub fn expose_secret_proof_of_citizenship(&self) -> Option<&SensitiveBytes> {
        self.details
            .image(DetailTag::ProofOfCitizenship)
            .map(|image| image.bytes())
    }
}
pub fn validate_dg11(bytes: &[u8]) -> Result<Dg11Validation, DataGroupValidationError> {
    Ok(Dg11Validation {
        details: AdditionalDetails::parse(bytes, DetailFamily::Personal)?,
    })
}
impl LdsEncode for Dg11Validation {
    type Error = DataGroupValidationError;
    fn encode_lds(&self) -> Result<SensitiveBytes, Self::Error> {
        self.details.encode_lds()
    }
}
impl zeroize::ZeroizeOnDrop for Dg11Validation {}
impl std::fmt::Debug for Dg11Validation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Dg11Validation([REDACTED])")
    }
}
