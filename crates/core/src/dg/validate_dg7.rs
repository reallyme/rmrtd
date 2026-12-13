// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::dg::displayed_images::{DisplayedImage, DisplayedImages};
use crate::dg::encoding::LdsEncode;
use crate::errors::{DataGroupId, DataGroupValidationError};
use crate::memory::SensitiveBytes;
pub const DG7_TAG: u32 = 0x67;
#[derive(Clone)]
pub struct Dg7Validation {
    container: DisplayedImages,
}
impl Dg7Validation {
    pub fn new(images: Vec<DisplayedImage>) -> Result<Self, DataGroupValidationError> {
        Ok(Self {
            container: DisplayedImages::new(DataGroupId::Dg7, images)?,
        })
    }
    pub fn displayed_images(&self) -> &DisplayedImages {
        &self.container
    }
    pub fn images(&self) -> &[DisplayedImage] {
        self.container.images()
    }
    pub fn image_count(&self) -> usize {
        self.container.image_count()
    }
    pub fn payload_length(&self) -> usize {
        self.container.payload_length()
    }
    pub fn raw(&self) -> &[u8] {
        self.container.raw()
    }
}
pub fn validate_dg7(input: &[u8]) -> Result<Dg7Validation, DataGroupValidationError> {
    Ok(Dg7Validation {
        container: DisplayedImages::parse(input, DataGroupId::Dg7)?,
    })
}
impl LdsEncode for Dg7Validation {
    type Error = DataGroupValidationError;
    fn encode_lds(&self) -> Result<SensitiveBytes, Self::Error> {
        self.container.encode_lds()
    }
}
impl zeroize::ZeroizeOnDrop for Dg7Validation {}
impl std::fmt::Debug for Dg7Validation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Dg7Validation([REDACTED])")
    }
}
