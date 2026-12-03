// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::Dg2Validation;
impl Dg2Validation {
    /// Select the corresponding record API before interpreting legacy scalar
    /// accessors. Modern identity/pose/property vocabularies are retained only
    /// in modern_faces; numeric compatibility slots do not translate them.
    pub fn primary_format(&self) -> crate::dg::biometric::BiometricFormat {
        self.primary_format
    }
    pub fn modern_faces(&self) -> &[super::Dg2ModernFace] {
        &self.modern_faces
    }

    pub fn nr_images(&self) -> u8 {
        self.nr_images
    }
    pub fn parsed_record_count(&self) -> usize {
        self.parsed_record_count
    }
    pub fn version_number(&self) -> u32 {
        self.version_number
    }
    pub fn length_of_record(&self) -> u32 {
        self.length_of_record
    }
    pub fn number_of_facial_images(&self) -> u16 {
        self.number_of_facial_images
    }
    pub fn facial_record_data_length(&self) -> u32 {
        self.facial_record_data_length
    }
    pub fn nr_feature_points(&self) -> u16 {
        self.nr_feature_points
    }
    pub fn gender(&self) -> u8 {
        self.gender
    }
    pub fn eye_color(&self) -> u8 {
        self.eye_color
    }
    pub fn hair_color(&self) -> u8 {
        self.hair_color
    }
    pub fn feature_mask(&self) -> u32 {
        self.feature_mask
    }
    pub fn expression(&self) -> u16 {
        self.expression
    }
    pub fn pose_angle(&self) -> u32 {
        self.pose_angle
    }
    pub fn pose_angle_uncertainty(&self) -> u32 {
        self.pose_angle_uncertainty
    }
    pub fn face_image_type(&self) -> u8 {
        self.face_image_type
    }
    pub fn image_data_type(&self) -> u8 {
        self.image_data_type
    }
    pub fn image_width(&self) -> u16 {
        self.image_width
    }
    pub fn image_height(&self) -> u16 {
        self.image_height
    }
    pub fn image_color_space(&self) -> u8 {
        self.image_color_space
    }
    pub fn source_type(&self) -> u8 {
        self.source_type
    }
    pub fn device_type(&self) -> u16 {
        self.device_type
    }
    pub fn quality(&self) -> u16 {
        self.quality
    }
    pub fn image_mime_type(&self) -> crate::models::ImageMimeType {
        self.image_mime_type
    }
    pub fn image_data(&self) -> &crate::memory::SensitiveBytes {
        &self.image_data
    }
    pub fn face_image_info(&self) -> &crate::models::FaceImageInfo {
        &self.face_image_info
    }
    pub fn biometric_payload_length(&self) -> usize {
        self.biometric_payload_length
    }
    pub fn image_payload_length(&self) -> usize {
        self.image_payload_length
    }
    pub fn face_records(&self) -> &[super::Dg2FaceRecord] {
        &self.face_records
    }
}
