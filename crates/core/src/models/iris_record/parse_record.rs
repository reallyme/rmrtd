// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::subtype::eye_code;
use super::{
    IRIS_HEADER_BYTES, IRIS_IMAGE_HEADER_BYTES, IRIS_SUBTYPE_BYTES, IrisCoordinates,
    IrisHeaderView, IrisSubtypeInput, IrisSubtypeView, MAX_IRIS_IMAGES, MAX_IRIS_RECORD_BYTES,
};
use crate::dg::biometric::Side;
use crate::dg::encoding::LdsEncode;
use crate::errors::IrisErrorReason as R;
use crate::memory::SensitiveBytes;
use zeroize::Zeroizing;

pub struct IrisRecordView<'a> {
    raw: &'a [u8],
    header: IrisHeaderView<'a>,
    eyes: Vec<IrisSubtypeView<'a>>,
}
impl<'a> IrisRecordView<'a> {
    /// Coordinate format comes from the enclosing CBEFF header (ISO 19794-6 6.1),
    /// never from an image marker or caller inference about the received pixels.
    pub fn parse(raw: &'a [u8], coordinates: IrisCoordinates) -> Result<Self, R> {
        if raw.len() > MAX_IRIS_RECORD_BYTES {
            return Err(R::TooLarge);
        }
        let header = IrisHeaderView::parse(
            raw.get(..IRIS_HEADER_BYTES).ok_or(R::Truncated)?,
            coordinates,
        )?;
        if usize::try_from(header.record_length()).map_err(|_| R::RecordLength)? != raw.len() {
            return Err(R::RecordLength);
        }
        let mut eyes = Vec::new();
        eyes.try_reserve_exact(usize::from(header.eye_count()))
            .map_err(|_| R::Allocation)?;
        let mut remaining = raw.get(IRIS_HEADER_BYTES..).ok_or(R::Truncated)?;
        let mut count = 0usize;
        for _ in 0..header.eye_count() {
            let (view, tail) = IrisSubtypeView::prefix(remaining, &header)?;
            count = count
                .checked_add(view.images().len())
                .ok_or(R::Arithmetic)?;
            if count > MAX_IRIS_IMAGES {
                return Err(R::ImageLimit);
            }
            // ISO/IEC 19794-6:2005 6.4 groups all unknown-eye images together;
            // two feature blocks must therefore identify distinct known eyes.
            let side = view.eye()?;
            if header.eye_count() == 2
                && (side == Side::Unspecified
                    || eyes
                        .iter()
                        .any(|v: &IrisSubtypeView<'_>| v.eye() == Ok(side)))
            {
                return Err(R::Eye);
            }
            eyes.push(view);
            remaining = tail;
        }
        if !remaining.is_empty() {
            return Err(R::EyeCount);
        }
        Ok(Self { raw, header, eyes })
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn header(&self) -> &IrisHeaderView<'a> {
        &self.header
    }
    pub fn eyes(&self) -> &[IrisSubtypeView<'a>] {
        &self.eyes
    }
    pub fn cbeff_subtype(&self) -> Result<Side, R> {
        if self.eyes.len() == 1 {
            self.eyes.first().ok_or(R::EyeCount)?.eye()
        } else {
            Ok(Side::Unspecified)
        }
    }
}
/// Owns erasing IIR bytes with an explicit coordinate profile. No implicit copies.
///
/// ```compile_fail
/// use rmrtd_core::models::iris_record::IrisRecord;
/// fn duplicate(record:IrisRecord){let _=record.clone();}
/// ```
///
/// ```compile_fail
/// use rmrtd_core::models::iris_record::IrisRecord;
/// fn outlive(record:IrisRecord){let view=record.view();drop(record);drop(view);}
/// ```
pub struct IrisRecord {
    raw: SensitiveBytes,
    coordinates: IrisCoordinates,
}
impl IrisRecord {
    pub fn parse(raw: &[u8], coordinates: IrisCoordinates) -> Result<Self, R> {
        IrisRecordView::parse(raw, coordinates)?;
        Ok(Self {
            raw: copy(raw)?,
            coordinates,
        })
    }
    /// Replaces only derived length/count fields, then validates the complete
    /// immutable record. Input headers remain wire schemas rather than unchecked casts.
    pub fn new(
        header: &[u8; IRIS_HEADER_BYTES],
        eyes: &[IrisSubtypeInput<'_>],
        coordinates: IrisCoordinates,
    ) -> Result<Self, R> {
        if !(1..=2).contains(&eyes.len()) {
            return Err(R::EyeCount);
        }
        let mut size = IRIS_HEADER_BYTES;
        let mut count = 0usize;
        for eye in eyes {
            if eye.images.is_empty() {
                return Err(R::ImageCount);
            }
            count = count.checked_add(eye.images.len()).ok_or(R::Arithmetic)?;
            if count > MAX_IRIS_IMAGES {
                return Err(R::ImageLimit);
            }
            size = size.checked_add(IRIS_SUBTYPE_BYTES).ok_or(R::Arithmetic)?;
            for image in eye.images {
                size = size
                    .checked_add(IRIS_IMAGE_HEADER_BYTES)
                    .and_then(|v| v.checked_add(image.payload.len()))
                    .ok_or(R::Arithmetic)?;
            }
        }
        let mut raw = allocate(size)?;
        raw.extend_from_slice(&header[..8]);
        raw.extend_from_slice(
            &u32::try_from(size)
                .map_err(|_| R::Arithmetic)?
                .to_be_bytes(),
        );
        raw.extend_from_slice(&header[12..14]);
        raw.push(u8::try_from(eyes.len()).map_err(|_| R::EyeCount)?);
        raw.extend_from_slice(&header[15..]);
        for eye in eyes {
            raw.push(eye_code(eye.eye));
            raw.extend_from_slice(
                &u16::try_from(eye.images.len())
                    .map_err(|_| R::ImageCount)?
                    .to_be_bytes(),
            );
            for image in eye.images {
                raw.extend_from_slice(&image.header[..7]);
                raw.extend_from_slice(
                    &u32::try_from(image.payload.len())
                        .map_err(|_| R::Arithmetic)?
                        .to_be_bytes(),
                );
                raw.extend_from_slice(image.payload);
            }
        }
        IrisRecordView::parse(&raw, coordinates)?;
        Ok(Self {
            raw: SensitiveBytes::from_vec(std::mem::take(&mut *raw)),
            coordinates,
        })
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn view(&self) -> Result<IrisRecordView<'_>, R> {
        IrisRecordView::parse(&self.raw, self.coordinates)
    }
}
pub(super) fn allocate(size: usize) -> Result<Zeroizing<Vec<u8>>, R> {
    if size > MAX_IRIS_RECORD_BYTES {
        return Err(R::TooLarge);
    }
    let mut raw = Zeroizing::new(Vec::new());
    raw.try_reserve_exact(size).map_err(|_| R::Allocation)?;
    Ok(raw)
}
pub(super) fn copy(raw: &[u8]) -> Result<SensitiveBytes, R> {
    let mut bytes = allocate(raw.len())?;
    bytes.extend_from_slice(raw);
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *bytes)))
}
impl zeroize::ZeroizeOnDrop for IrisRecord {}
impl LdsEncode for IrisRecord {
    type Error = R;
    fn encode_lds(&self) -> Result<SensitiveBytes, R> {
        copy(&self.raw)
    }
}
impl LdsEncode for IrisRecordView<'_> {
    type Error = R;
    fn encode_lds(&self) -> Result<SensitiveBytes, R> {
        copy(self.raw)
    }
}
impl std::fmt::Debug for IrisRecordView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IrisRecordView([REDACTED])")
    }
}
impl std::fmt::Debug for IrisRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IrisRecord([REDACTED])")
    }
}
