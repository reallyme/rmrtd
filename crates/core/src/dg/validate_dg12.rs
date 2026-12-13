// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::dg::additional_details::{AdditionalDetails, DetailFamily, DetailTag};
use crate::dg::encoding::LdsEncode;
use crate::errors::DataGroupValidationError;
use crate::memory::{SensitiveBytes, SensitiveText};
pub const DG12_TAG: u32 = 0x6c;
/// Protected clones retain independent owners; construction always validates wire bytes.
#[derive(Clone)]
pub struct Dg12Validation {
    details: AdditionalDetails,
}
impl Dg12Validation {
    pub fn details(&self) -> &AdditionalDetails {
        &self.details
    }
    pub fn payload_length(&self) -> usize {
        self.details.payload_length()
    }
    pub fn expose_secret_issuing_authority(&self) -> Option<&SensitiveText> {
        self.details.text(DetailTag::IssuingAuthority)
    }
    pub fn expose_secret_date_of_issue(&self) -> Option<&SensitiveText> {
        self.details.text(DetailTag::IssueDate)
    }
    pub fn expose_secret_other_persons_details(&self) -> Option<&SensitiveText> {
        self.details.text(DetailTag::OtherPersons)
    }
    pub fn expose_secret_endorsements_or_observations(&self) -> Option<&SensitiveText> {
        self.details.text(DetailTag::Endorsements)
    }
    pub fn expose_secret_tax_or_exit_requirements(&self) -> Option<&SensitiveText> {
        self.details.text(DetailTag::TaxRequirements)
    }
    pub fn expose_secret_personalization_time(&self) -> Option<&SensitiveText> {
        self.details.text(DetailTag::PersonalizationTime)
    }
    pub fn expose_secret_personalization_device_serial_nr(&self) -> Option<&SensitiveText> {
        self.details.text(DetailTag::PersonalizationSerial)
    }
    pub fn expose_secret_names_of_other_persons(&self) -> Option<&[SensitiveText]> {
        self.details.list(DetailTag::OtherPersons)
    }
    /// Unverified image bytes; image decoding is a separate validation boundary.
    pub fn expose_secret_front_image(&self) -> Option<&SensitiveBytes> {
        self.details
            .image(DetailTag::FrontImage)
            .map(|image| image.bytes())
    }
    /// Unverified image bytes; image decoding is a separate validation boundary.
    pub fn expose_secret_rear_image(&self) -> Option<&SensitiveBytes> {
        self.details
            .image(DetailTag::RearImage)
            .map(|image| image.bytes())
    }
}
pub fn validate_dg12(bytes: &[u8]) -> Result<Dg12Validation, DataGroupValidationError> {
    Ok(Dg12Validation {
        details: AdditionalDetails::parse(bytes, DetailFamily::Document)?,
    })
}
impl LdsEncode for Dg12Validation {
    type Error = DataGroupValidationError;
    fn encode_lds(&self) -> Result<SensitiveBytes, Self::Error> {
        self.details.encode_lds()
    }
}
impl zeroize::ZeroizeOnDrop for Dg12Validation {}
impl std::fmt::Debug for Dg12Validation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Dg12Validation([REDACTED])")
    }
}
