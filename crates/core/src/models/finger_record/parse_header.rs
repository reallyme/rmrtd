// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    FINGER_HEADER_BYTES, FINGER_IDENTIFIER, FINGER_VERSION, FingerCompression, ScaleUnits,
};
use crate::errors::FingerErrorReason as R;

pub struct FingerHeaderView<'a> {
    raw: &'a [u8; FINGER_HEADER_BYTES],
}
impl<'a> FingerHeaderView<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, R> {
        let raw = <&[u8; FINGER_HEADER_BYTES]>::try_from(raw).map_err(|_| R::Truncated)?;
        if raw[..4] != FINGER_IDENTIFIER {
            return Err(R::Identifier);
        }
        if raw[4..8] != FINGER_VERSION {
            return Err(R::Version);
        }
        let header = Self { raw };
        // ISO/IEC 19794-4:2005 8.2.5 reserves the high four device bits.
        if header.capture_device() & 0xf000 != 0 {
            return Err(R::CaptureDevice);
        }
        if !matches!(header.acquisition_level(), 10 | 20 | 30 | 31 | 35 | 40 | 41) {
            return Err(R::AcquisitionLevel);
        }
        header.units()?;
        let [sx, sy] = header.scan_resolution();
        let [ix, iy] = header.image_resolution();
        if sx == 0 || sy == 0 || ix == 0 || iy == 0 || ix > sx || iy > sy {
            return Err(R::Resolution);
        }
        if !(1..=16).contains(&header.depth()) {
            return Err(R::Depth);
        }
        header.compression()?;
        // ISO/IEC 19794-4:2005 8.2.15 requires both reserved bytes to be zero.
        if raw[30..32] != [0, 0] {
            return Err(R::Reserved);
        }
        if header.image_count() == 0 {
            return Err(R::ImageCount);
        }
        let image_header =
            u64::try_from(super::FINGER_IMAGE_HEADER_BYTES).map_err(|_| R::Arithmetic)?;
        let record_header = u64::try_from(FINGER_HEADER_BYTES).map_err(|_| R::Arithmetic)?;
        let minimum = u64::from(header.image_count())
            .checked_mul(image_header)
            .and_then(|v| v.checked_add(record_header))
            .ok_or(R::Arithmetic)?;
        if header.record_length() < minimum {
            return Err(R::RecordLength);
        }
        Ok(header)
    }
    pub fn raw(&self) -> &'a [u8; FINGER_HEADER_BYTES] {
        self.raw
    }
    pub fn record_length(&self) -> u64 {
        let h = self.raw;
        u64::from_be_bytes([0, 0, h[8], h[9], h[10], h[11], h[12], h[13]])
    }
    pub fn capture_device(&self) -> u16 {
        u16::from_be_bytes([self.raw[14], self.raw[15]])
    }
    pub fn acquisition_level(&self) -> u16 {
        u16::from_be_bytes([self.raw[16], self.raw[17]])
    }
    pub fn image_count(&self) -> u8 {
        self.raw[18]
    }
    pub fn units(&self) -> Result<ScaleUnits, R> {
        self.raw[19].try_into()
    }
    pub fn scan_resolution(&self) -> [u16; 2] {
        [
            u16::from_be_bytes([self.raw[20], self.raw[21]]),
            u16::from_be_bytes([self.raw[22], self.raw[23]]),
        ]
    }
    pub fn image_resolution(&self) -> [u16; 2] {
        [
            u16::from_be_bytes([self.raw[24], self.raw[25]]),
            u16::from_be_bytes([self.raw[26], self.raw[27]]),
        ]
    }
    pub fn depth(&self) -> u8 {
        self.raw[28]
    }
    pub fn compression(&self) -> Result<FingerCompression, R> {
        self.raw[29].try_into()
    }
}
impl std::fmt::Debug for FingerHeaderView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FingerHeaderView([REDACTED])")
    }
}
