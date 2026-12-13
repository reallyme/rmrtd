// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

pub const JPEG_MIME_TYPE: &str = "image/jpeg";
pub const JPEG2000_MIME_TYPE: &str = "image/jp2";
pub const WSQ_MIME_TYPE: &str = "image/x-wsq";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ImageType {
    Unknown = -1,
    Portrait = 0,
    SignatureOrMark = 1,
    Finger = 2,
    Iris = 3,
}

impl ImageType {
    #[must_use]
    pub fn to_human_string(self) -> &'static str {
        match self {
            Self::Portrait => "Portrait",
            Self::SignatureOrMark => "Signature or usual mark",
            Self::Finger => "Finger",
            Self::Iris => "Iris",
            Self::Unknown => "Unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageMimeType {
    Jpeg,
    Jpeg2000,
    Wsq,
}

impl ImageMimeType {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Jpeg => JPEG_MIME_TYPE,
            Self::Jpeg2000 => JPEG2000_MIME_TYPE,
            Self::Wsq => WSQ_MIME_TYPE,
        }
    }

    #[must_use]
    pub fn from_dg2_image_data_type(image_data_type: u8) -> Option<Self> {
        match image_data_type {
            0x00 => Some(Self::Jpeg),
            0x01 => Some(Self::Jpeg2000),
            _ => None,
        }
    }

    #[must_use]
    pub fn from_image_prefix(image_data: &[u8]) -> Option<Self> {
        const JPEG_PREFIX: [u8; 3] = [0xFF, 0xD8, 0xFF];
        const JPEG2000_BITMAP_PREFIX: [u8; 10] =
            [0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20, 0x0D, 0x0A];
        const JPEG2000_CODESTREAM_PREFIX: [u8; 4] = [0xFF, 0x4F, 0xFF, 0x51];
        const WSQ_PREFIX: [u8; 2] = [0xFF, 0xA0];

        if image_data.starts_with(&JPEG_PREFIX) {
            return Some(Self::Jpeg);
        }
        if image_data.starts_with(&JPEG2000_BITMAP_PREFIX)
            || image_data.starts_with(&JPEG2000_CODESTREAM_PREFIX)
        {
            return Some(Self::Jpeg2000);
        }
        if image_data.starts_with(&WSQ_PREFIX) {
            return Some(Self::Wsq);
        }
        None
    }
}
