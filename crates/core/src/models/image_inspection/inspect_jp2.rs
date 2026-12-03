// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{Header, cursor::Cursor, jpeg2000};
use crate::errors::DisplayedImageErrorReason as Reason;
const SIGNATURE: u32 = 0x6a502020;
const FILE_TYPE: u32 = 0x66747970;
const HEADER: u32 = 0x6a703268;
const IMAGE_HEADER: u32 = 0x69686472;
const COLOUR: u32 = 0x636f6c72;
const CODESTREAM: u32 = 0x6a703263;
const JP2_BRAND: u32 = 0x6a703220;
const MAX_BOXES: usize = 64;
struct BoxView<'a> {
    kind: u32,
    value: &'a [u8],
}
fn next_box<'a>(cursor: &mut Cursor<'a>) -> Result<BoxView<'a>, Reason> {
    let start = cursor.position();
    let short = cursor.u32()?;
    let kind = cursor.u32()?;
    // T.800 I.4: LBox includes the header; XLBox is a checked 64-bit length.
    let size = match short {
        0 => None,
        1 => Some(usize::try_from(cursor.u64()?).map_err(|_| Reason::ArithmeticOverflow)?),
        _ => Some(usize::try_from(short).map_err(|_| Reason::ArithmeticOverflow)?),
    };
    let value = if let Some(size) = size {
        let header = cursor
            .position()
            .checked_sub(start)
            .ok_or(Reason::ArithmeticOverflow)?;
        cursor.read(size.checked_sub(header).ok_or(Reason::InvalidImage)?)?
    } else {
        cursor.read(cursor.remaining()?)?
    };
    Ok(BoxView { kind, value })
}
pub(super) fn inspect(input: &[u8]) -> Result<Header, Reason> {
    let mut cursor = Cursor::new(input);
    let signature = next_box(&mut cursor)?;
    // T.800 I.2.2 fixes signature/file-type ordering and header-before-codestream.
    if signature.kind != SIGNATURE
        || signature.value != [13, 10, 135, 10]
        || cursor.position() != 12
    {
        return Err(Reason::InvalidImage);
    }
    let file_type = next_box(&mut cursor)?;
    if file_type.kind != FILE_TYPE {
        return Err(Reason::InvalidImage);
    }
    file_type_box(file_type.value)?;
    let mut header = None;
    let mut stream = None;
    let mut boxes = 2_usize;
    while !cursor.end() {
        boxes = boxes.checked_add(1).ok_or(Reason::ArithmeticOverflow)?;
        if boxes > MAX_BOXES {
            return Err(Reason::StructureLimit);
        }
        let item = next_box(&mut cursor)?;
        match item.kind {
            HEADER => {
                if header.is_some() || stream.is_some() {
                    return Err(Reason::InvalidImage);
                }
                header = Some(header_box(item.value)?);
            }
            CODESTREAM => {
                if header.is_none() {
                    return Err(Reason::InvalidImage);
                }
                if stream.is_some() {
                    return Err(Reason::UnsupportedCoding);
                }
                stream = Some(jpeg2000::inspect(item.value)?);
            }
            SIGNATURE | FILE_TYPE => return Err(Reason::InvalidImage),
            _ => {}
        }
    }
    let header = header.ok_or(Reason::InvalidImage)?;
    let stream = stream.ok_or(Reason::InvalidImage)?;
    if header.width != stream.width
        || header.height != stream.height
        || header.components != stream.components
    {
        return Err(Reason::HeaderMismatch);
    }
    Ok(header)
}
fn file_type_box(value: &[u8]) -> Result<(), Reason> {
    let mut cursor = Cursor::new(value);
    if cursor.u32()? != JP2_BRAND || cursor.u32()? != 0 {
        return Err(Reason::UnsupportedCoding);
    }
    let mut compatible = false;
    while !cursor.end() {
        compatible |= cursor.u32()? == JP2_BRAND;
    }
    if !compatible {
        return Err(Reason::UnsupportedCoding);
    }
    Ok(())
}
fn header_box(value: &[u8]) -> Result<Header, Reason> {
    let mut cursor = Cursor::new(value);
    let first = next_box(&mut cursor)?;
    if first.kind != IMAGE_HEADER {
        return Err(Reason::InvalidImage);
    }
    let mut data = Cursor::new(first.value);
    let height = data.u32()?;
    let width = data.u32()?;
    let components = data.u16()?;
    if width == 0 || height == 0 || !matches!(components, 1 | 3) {
        return Err(Reason::InvalidDimensions);
    }
    if data.u8()? != 7 || data.u8()? != 7 {
        return Err(Reason::UnsupportedCoding);
    }
    if data.u8()? > 1 || data.u8()? > 1 || !data.end() {
        return Err(Reason::InvalidImage);
    }
    let mut colour = false;
    let mut boxes = 1_usize;
    while !cursor.end() {
        boxes = boxes.checked_add(1).ok_or(Reason::ArithmeticOverflow)?;
        if boxes > MAX_BOXES {
            return Err(Reason::StructureLimit);
        }
        let item = next_box(&mut cursor)?;
        match item.kind {
            IMAGE_HEADER => return Err(Reason::InvalidImage),
            COLOUR => {
                if colour {
                    return Err(Reason::UnsupportedCoding);
                }
                let mut value = Cursor::new(item.value);
                if value.u8()? != 1 || value.u8()? != 0 || value.u8()? != 0 {
                    return Err(Reason::UnsupportedCoding);
                }
                let space = value.u32()?;
                if !matches!((space, components), (16, 3) | (17, 1) | (18, 3)) || !value.end() {
                    return Err(Reason::HeaderMismatch);
                }
                colour = true;
            }
            0x62706363 | 0x70636c72 | 0x636d6170 | 0x63646566 => {
                return Err(Reason::UnsupportedCoding);
            }
            _ => {}
        }
    }
    if !colour {
        return Err(Reason::InvalidImage);
    }
    Ok(Header {
        width,
        height,
        components: u8::try_from(components).map_err(|_| Reason::ArithmeticOverflow)?,
    })
}
