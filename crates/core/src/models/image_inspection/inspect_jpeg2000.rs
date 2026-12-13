// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{Header, MAX_STRUCTURE_ITEMS, cursor::Cursor};
use crate::errors::DisplayedImageErrorReason as Reason;
const SOC: u16 = 0xff4f;
const SIZ: u16 = 0xff51;
const COD: u16 = 0xff52;
const QCD: u16 = 0xff5c;
const SOT: u16 = 0xff90;
const SOD: u16 = 0xff93;
const EOC: u16 = 0xffd9;
const COM: u16 = 0xff64;
/// Selected T.800 (06/2019) Part 1 subset: zero-origin, single tile/part, 8-bit
/// unsigned components, main-header coding/quantization and opaque packet data.
pub(super) fn inspect(input: &[u8]) -> Result<Header, Reason> {
    let mut cursor = Cursor::new(input);
    if cursor.u16()? != SOC || cursor.u16()? != SIZ {
        return Err(Reason::InvalidImage);
    }
    let header = sizing(cursor.segment()?)?;
    let mut coding = None;
    let mut quantization: Option<&[u8]> = None;
    let mut items = 0_usize;
    loop {
        items = items.checked_add(1).ok_or(Reason::ArithmeticOverflow)?;
        if items > MAX_STRUCTURE_ITEMS {
            return Err(Reason::StructureLimit);
        }
        let start = cursor.position();
        let marker = cursor.u16()?;
        match marker {
            COD => {
                if coding.is_some() {
                    return Err(Reason::InvalidImage);
                }
                coding = Some(coding_style(cursor.segment()?, header.components)?);
            }
            QCD => {
                if quantization.is_some() {
                    return Err(Reason::InvalidImage);
                }
                quantization = Some(cursor.segment()?);
            }
            COM => {
                let mut comment = Cursor::new(cursor.segment()?);
                if comment.u16()? > 1 {
                    return Err(Reason::InvalidImage);
                }
            }
            SOT => {
                let (decomposition, transform) = coding.ok_or(Reason::InvalidImage)?;
                check_quantization(
                    quantization.ok_or(Reason::InvalidImage)?,
                    decomposition,
                    transform,
                )?;
                tile(&mut cursor, start, input.len())?;
                if cursor.u16()? != EOC || !cursor.end() {
                    return Err(Reason::InvalidImage);
                }
                return Ok(header);
            }
            SOC | SIZ | SOD | EOC => return Err(Reason::InvalidImage),
            _ => return Err(Reason::UnsupportedCoding),
        }
    }
}
fn sizing(value: &[u8]) -> Result<Header, Reason> {
    let mut cursor = Cursor::new(value);
    if cursor.u16()? != 0 {
        return Err(Reason::UnsupportedCoding);
    }
    // T.800 A.5.1: SIZ is unique, immediately after SOC; component count binds
    // the marker length. Origins and tile layout are explicit profile restrictions.
    let width = cursor.u32()?;
    let height = cursor.u32()?;
    let x_origin = cursor.u32()?;
    let y_origin = cursor.u32()?;
    let tile_width = cursor.u32()?;
    let tile_height = cursor.u32()?;
    let tile_x = cursor.u32()?;
    let tile_y = cursor.u32()?;
    let components = cursor.u16()?;
    if width == 0 || height == 0 || tile_width == 0 || tile_height == 0 {
        return Err(Reason::InvalidDimensions);
    }
    if x_origin != 0
        || y_origin != 0
        || tile_x != 0
        || tile_y != 0
        || tile_width < width
        || tile_height < height
        || !matches!(components, 1 | 3)
    {
        return Err(Reason::UnsupportedCoding);
    }
    for _ in 0..components {
        if cursor.read(3)? != [7, 1, 1] {
            return Err(Reason::UnsupportedCoding);
        }
    }
    if !cursor.end() {
        return Err(Reason::InvalidImage);
    }
    Ok(Header {
        width,
        height,
        components: u8::try_from(components).map_err(|_| Reason::ArithmeticOverflow)?,
    })
}
fn coding_style(value: &[u8], components: u8) -> Result<(u8, u8), Reason> {
    let mut cursor = Cursor::new(value);
    if cursor.u8()? != 0 {
        return Err(Reason::UnsupportedCoding);
    }
    if cursor.u8()? > 4 || cursor.u16()? == 0 {
        return Err(Reason::InvalidImage);
    }
    let mct = cursor.u8()?;
    if mct > 1 || mct == 1 && components != 3 {
        return Err(Reason::UnsupportedCoding);
    }
    let decomposition = cursor.u8()?;
    let block_x = cursor.u8()?;
    let block_y = cursor.u8()?;
    if decomposition > 32
        || block_x > 8
        || block_y > 8
        || u16::from(block_x)
            .checked_add(u16::from(block_y))
            .ok_or(Reason::ArithmeticOverflow)?
            > 8
    {
        return Err(Reason::InvalidImage);
    }
    if cursor.u8()? != 0 {
        return Err(Reason::UnsupportedCoding);
    }
    let transform = cursor.u8()?;
    if transform > 1 || !cursor.end() {
        return Err(Reason::InvalidImage);
    }
    Ok((decomposition, transform))
}
fn check_quantization(value: &[u8], decomposition: u8, transform: u8) -> Result<(), Reason> {
    let mut cursor = Cursor::new(value);
    let style = cursor.u8()? & 31;
    let bands = usize::from(decomposition)
        .checked_mul(3)
        .and_then(|n| n.checked_add(1))
        .ok_or(Reason::ArithmeticOverflow)?;
    let length = match style {
        0 => bands,
        1 => 2,
        2 => bands.checked_mul(2).ok_or(Reason::ArithmeticOverflow)?,
        _ => return Err(Reason::UnsupportedCoding),
    };
    if transform == 1 && style != 0 {
        return Err(Reason::InvalidImage);
    }
    let steps = cursor.read(length)?;
    if style == 0 && steps.iter().any(|step| step & 7 != 0) || !cursor.end() {
        return Err(Reason::InvalidImage);
    }
    Ok(())
}
fn tile(cursor: &mut Cursor<'_>, start: usize, input_length: usize) -> Result<(), Reason> {
    let mut header = Cursor::new(cursor.segment()?);
    if header.u16()? != 0 {
        return Err(Reason::UnsupportedCoding);
    }
    let length = usize::try_from(header.u32()?).map_err(|_| Reason::ArithmeticOverflow)?;
    if header.u8()? != 0 || header.u8()? > 1 || !header.end() {
        return Err(Reason::UnsupportedCoding);
    }
    // T.800 A.4.2: Psot counts from the SOT marker; zero extends the final
    // tile-part to EOC. Tile-header overrides and multiple parts are unsupported.
    if cursor.u16()? != SOD {
        return Err(Reason::UnsupportedCoding);
    }
    let end = if length == 0 {
        input_length.checked_sub(2).ok_or(Reason::InvalidImage)?
    } else {
        start
            .checked_add(length)
            .ok_or(Reason::ArithmeticOverflow)?
    };
    if end <= cursor.position() {
        return Err(Reason::InvalidImage);
    }
    cursor.set_position(end)
}
