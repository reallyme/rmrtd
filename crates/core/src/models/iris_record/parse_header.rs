// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    IRIS_HEADER_BYTES, IrisCoordinates, IrisFormat, IrisOrientation, IrisScan, MAX_IRIS_DIMENSION,
    MAX_IRIS_PIXELS,
};
use crate::errors::IrisErrorReason as R;
use std::num::{NonZeroU8, NonZeroU16};

pub struct IrisHeaderView<'a> {
    raw: &'a [u8; IRIS_HEADER_BYTES],
    coordinates: IrisCoordinates,
}
impl<'a> IrisHeaderView<'a> {
    pub fn parse(raw: &'a [u8], coordinates: IrisCoordinates) -> Result<Self, R> {
        let raw = <&[u8; IRIS_HEADER_BYTES]>::try_from(raw).map_err(|_| R::Truncated)?;
        if raw[..4] != *b"IIR\0" {
            return Err(R::Identifier);
        }
        if raw[4..8] != *b"010\0" {
            return Err(R::Version);
        }
        let h = Self { raw, coordinates };
        if h.header_length() != 45 {
            return Err(R::HeaderLength);
        }
        if !(1..=2).contains(&h.eye_count()) {
            return Err(R::EyeCount);
        }
        let minimum = usize::from(h.eye_count())
            .checked_mul(
                super::IRIS_SUBTYPE_BYTES
                    .checked_add(super::IRIS_IMAGE_HEADER_BYTES)
                    .ok_or(R::Arithmetic)?,
            )
            .and_then(|v| v.checked_add(IRIS_HEADER_BYTES))
            .ok_or(R::Arithmetic)?;
        if usize::try_from(h.record_length()).map_err(|_| R::RecordLength)? < minimum {
            return Err(R::RecordLength);
        }
        // ISO/IEC 19794-6:2005 table 2 assigns two scan bits, followed by
        // occlusion, filling and boundary bits. Unassigned bits carry no meaning.
        if h.properties() & 0xfe00 != 0 {
            return Err(R::Reserved);
        }
        let horizontal = h.horizontal_orientation()?;
        let vertical = h.vertical_orientation()?;
        if raw[28] > 1 {
            return Err(R::Properties);
        }
        match coordinates {
            IrisCoordinates::Rectilinear => {
                // Local canonical-profile rule: polar-only fields must be clear.
                if h.properties() & 0x01c0 != 0 || h.standard_transformation() {
                    return Err(R::Properties);
                }
            }
            IrisCoordinates::Polar => {
                // ISO/IEC 19794-6:2005 6.3.2.6 requires orientation correction.
                if horizontal == IrisOrientation::Flipped || vertical == IrisOrientation::Flipped {
                    return Err(R::Properties);
                }
            }
        }
        let format = h.format()?;
        // ISO/IEC 19794-6:2005 6.3.2.4 prohibits lossy compression after
        // reserved-value occlusion marking. Full codec validation is separate.
        if coordinates == IrisCoordinates::Polar
            && h.occlusions_marked()
            && matches!(format, IrisFormat::MonoJpeg | IrisFormat::RgbJpeg)
        {
            return Err(R::Properties);
        }
        if raw[27] != 0 && raw[27] < 8 {
            return Err(R::Depth);
        }
        if format.is_raw() && (h.width().is_none() || h.height().is_none()) {
            return Err(R::Dimensions);
        }
        if format.is_raw() && h.depth().is_none() {
            return Err(R::Depth);
        }
        let [width, height] = [
            h.width().map_or(0, NonZeroU16::get),
            h.height().map_or(0, NonZeroU16::get),
        ];
        let pixels = usize::from(width)
            .checked_mul(usize::from(height))
            .ok_or(R::Arithmetic)?;
        if width > MAX_IRIS_DIMENSION || height > MAX_IRIS_DIMENSION || pixels > MAX_IRIS_PIXELS {
            return Err(R::DimensionLimit);
        }
        let id = h.device_identifier();
        if !id.iter().all(|v| *v == 0)
            && !id.iter().all(|v| *v == b'0')
            && (!matches!(id.first(), Some(b'D' | b'M' | b'P'))
                || id.iter().any(|v| *v != 0 && !(0x20..=0x7e).contains(v)))
        {
            return Err(R::DeviceIdentifier);
        }
        Ok(h)
    }
    pub fn raw(&self) -> &'a [u8; IRIS_HEADER_BYTES] {
        self.raw
    }
    pub fn coordinates(&self) -> IrisCoordinates {
        self.coordinates
    }
    pub fn record_length(&self) -> u32 {
        u32::from_be_bytes([self.raw[8], self.raw[9], self.raw[10], self.raw[11]])
    }
    pub fn capture_device(&self) -> Option<NonZeroU16> {
        NonZeroU16::new(u16::from_be_bytes([self.raw[12], self.raw[13]]))
    }
    pub fn eye_count(&self) -> u8 {
        self.raw[14]
    }
    pub fn header_length(&self) -> u16 {
        u16::from_be_bytes([self.raw[15], self.raw[16]])
    }
    pub fn properties(&self) -> u16 {
        u16::from_be_bytes([self.raw[17], self.raw[18]])
    }
    pub fn horizontal_orientation(&self) -> Result<IrisOrientation, R> {
        (self.properties() & 3).try_into()
    }
    pub fn vertical_orientation(&self) -> Result<IrisOrientation, R> {
        ((self.properties() >> 2) & 3).try_into()
    }
    pub fn scan(&self) -> IrisScan {
        IrisScan::from_bits(self.properties() >> 4)
    }
    pub fn occlusions_marked(&self) -> bool {
        self.properties() & 0x40 != 0
    }
    pub fn maximum_occlusion_fill(&self) -> bool {
        self.properties() & 0x80 != 0
    }
    pub fn boundaries_extracted(&self) -> bool {
        self.properties() & 0x100 != 0
    }
    pub fn iris_diameter(&self) -> Option<NonZeroU16> {
        NonZeroU16::new(u16::from_be_bytes([self.raw[19], self.raw[20]]))
    }
    pub fn format(&self) -> Result<IrisFormat, R> {
        u16::from_be_bytes([self.raw[21], self.raw[22]]).try_into()
    }
    pub fn width(&self) -> Option<NonZeroU16> {
        NonZeroU16::new(u16::from_be_bytes([self.raw[23], self.raw[24]]))
    }
    pub fn height(&self) -> Option<NonZeroU16> {
        NonZeroU16::new(u16::from_be_bytes([self.raw[25], self.raw[26]]))
    }
    pub fn depth(&self) -> Option<NonZeroU8> {
        NonZeroU8::new(self.raw[27])
    }
    pub fn standard_transformation(&self) -> bool {
        self.raw[28] == 1
    }
    pub fn device_identifier(&self) -> &'a [u8] {
        &self.raw[29..45]
    }
}
impl std::fmt::Debug for IrisHeaderView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IrisHeaderView([REDACTED])")
    }
}
