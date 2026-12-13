// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::dg::displayed_images::{DisplayedImage, DisplayedImages};
use crate::dg::encoding::LdsEncode;
use crate::errors::{DataGroupId, DataGroupValidationError};
use crate::memory::SensitiveBytes;
pub const DG5_TAG: u32 = 0x65;
#[derive(Clone)]
pub struct Dg5Validation {
    container: DisplayedImages,
}
impl Dg5Validation {
    pub fn new(images: Vec<DisplayedImage>) -> Result<Self, DataGroupValidationError> {
        Ok(Self {
            container: DisplayedImages::new(DataGroupId::Dg5, images)?,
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
pub fn validate_dg5(input: &[u8]) -> Result<Dg5Validation, DataGroupValidationError> {
    Ok(Dg5Validation {
        container: DisplayedImages::parse(input, DataGroupId::Dg5)?,
    })
}
impl LdsEncode for Dg5Validation {
    type Error = DataGroupValidationError;
    fn encode_lds(&self) -> Result<SensitiveBytes, Self::Error> {
        self.container.encode_lds()
    }
}
impl zeroize::ZeroizeOnDrop for Dg5Validation {}
impl std::fmt::Debug for Dg5Validation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Dg5Validation([REDACTED])")
    }
}
