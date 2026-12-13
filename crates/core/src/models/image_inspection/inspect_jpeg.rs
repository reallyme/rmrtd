// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{Header, MAX_STRUCTURE_ITEMS, cursor::Cursor};
use crate::errors::DisplayedImageErrorReason as Reason;
use zeroize::{Zeroize, ZeroizeOnDrop};
const SOI: u8 = 0xd8;
const EOI: u8 = 0xd9;
const SOF0: u8 = 0xc0;
const SOS: u8 = 0xda;
#[derive(Zeroize, ZeroizeOnDrop)]
struct Frame {
    header: Header,
    ids: [u8; 3],
    quant: [u8; 3],
}
/// T.81 Annex B marker framing, with the T.871 baseline JFIF subset.
pub(super) fn inspect(input: &[u8]) -> Result<Header, Reason> {
    let mut cursor = Cursor::new(input);
    if cursor.u16()? != 0xffd8 {
        return Err(Reason::InvalidImage);
    }
    if marker(&mut cursor)? != 0xe0 {
        return Err(Reason::UnsupportedCoding);
    }
    jfif(cursor.segment()?)?;
    let mut frame: Option<Frame> = None;
    let mut quant = 0_u16;
    let mut huffman = 0_u16;
    let mut scanned = 0_u8;
    let mut restart_interval = 0_u16;
    let mut items = 0_usize;
    loop {
        items = items.checked_add(1).ok_or(Reason::ArithmeticOverflow)?;
        if items > MAX_STRUCTURE_ITEMS {
            return Err(Reason::StructureLimit);
        }
        let code = marker(&mut cursor)?;
        match code {
            EOI => {
                let frame = frame.as_ref().ok_or(Reason::InvalidImage)?;
                let expected = (1_u8
                    .checked_shl(u32::from(frame.header.components))
                    .ok_or(Reason::ArithmeticOverflow)?)
                .checked_sub(1)
                .ok_or(Reason::ArithmeticOverflow)?;
                if scanned != expected || !cursor.end() {
                    return Err(Reason::InvalidImage);
                }
                return Ok(frame.header.clone());
            }
            SOI | 0xd0..=0xd7 => return Err(Reason::InvalidImage),
            SOF0 => {
                if frame.is_some() || scanned != 0 {
                    return Err(Reason::InvalidImage);
                }
                frame = Some(parse_frame(cursor.segment()?)?);
            }
            0xdb => quantization(cursor.segment()?, &mut quant)?,
            0xc4 => huffman_tables(cursor.segment()?, &mut huffman)?,
            0xdd => {
                let mut value = Cursor::new(cursor.segment()?);
                restart_interval = value.u16()?;
                if !value.end() {
                    return Err(Reason::InvalidImage);
                }
            }
            SOS => {
                let frame = frame.as_ref().ok_or(Reason::InvalidImage)?;
                let mask = scan_header(cursor.segment()?, frame, quant, huffman)?;
                if scanned & mask != 0 {
                    return Err(Reason::InvalidImage);
                }
                entropy(&mut cursor, restart_interval)?;
                scanned |= mask;
            }
            0xe0 => return Err(Reason::UnsupportedCoding),
            0xe1..=0xef | 0xfe => {
                cursor.segment()?;
            }
            _ => return Err(Reason::UnsupportedCoding),
        }
    }
}
fn marker(cursor: &mut Cursor<'_>) -> Result<u8, Reason> {
    if cursor.u8()? != 0xff {
        return Err(Reason::InvalidImage);
    }
    loop {
        let byte = cursor.u8()?;
        if byte == 0xff {
            continue;
        }
        if byte == 0 {
            return Err(Reason::InvalidImage);
        }
        return Ok(byte);
    }
}
fn jfif(value: &[u8]) -> Result<(), Reason> {
    let mut cursor = Cursor::new(value);
    // T.871, 6.3 and 10.1 require APP0/JFIF immediately after SOI.
    if cursor.read(5)? != b"JFIF\0" {
        return Err(Reason::UnsupportedCoding);
    }
    if cursor.u8()? != 1 || cursor.u8()? > 2 {
        return Err(Reason::UnsupportedCoding);
    }
    if cursor.u8()? > 2 || cursor.u16()? == 0 || cursor.u16()? == 0 {
        return Err(Reason::InvalidImage);
    }
    let width = usize::from(cursor.u8()?);
    let height = usize::from(cursor.u8()?);
    let size = width
        .checked_mul(height)
        .and_then(|n| n.checked_mul(3))
        .ok_or(Reason::ArithmeticOverflow)?;
    cursor.read(size)?;
    if !cursor.end() {
        return Err(Reason::InvalidImage);
    }
    Ok(())
}
fn parse_frame(value: &[u8]) -> Result<Frame, Reason> {
    let mut cursor = Cursor::new(value);
    if cursor.u8()? != 8 {
        return Err(Reason::UnsupportedCoding);
    }
    let height = u32::from(cursor.u16()?);
    let width = u32::from(cursor.u16()?);
    let components = cursor.u8()?;
    if width == 0 || height == 0 {
        return Err(Reason::InvalidDimensions);
    }
    if !matches!(components, 1 | 3) {
        return Err(Reason::UnsupportedCoding);
    }
    let mut frame = Frame {
        header: Header {
            width,
            height,
            components,
        },
        ids: [0; 3],
        quant: [0; 3],
    };
    let mut blocks = 0_usize;
    for i in 0..usize::from(components) {
        let id = cursor.u8()?;
        if id
            != u8::try_from(i.checked_add(1).ok_or(Reason::ArithmeticOverflow)?)
                .map_err(|_| Reason::ArithmeticOverflow)?
        {
            return Err(Reason::UnsupportedCoding);
        }
        let sampling = cursor.u8()?;
        let h = sampling >> 4;
        let v = sampling & 15;
        if !(1..=4).contains(&h) || !(1..=4).contains(&v) {
            return Err(Reason::InvalidImage);
        }
        blocks = blocks
            .checked_add(
                usize::from(h)
                    .checked_mul(usize::from(v))
                    .ok_or(Reason::ArithmeticOverflow)?,
            )
            .ok_or(Reason::ArithmeticOverflow)?;
        let q = cursor.u8()?;
        if q > 3 {
            return Err(Reason::InvalidImage);
        }
        frame.ids[i] = id;
        frame.quant[i] = q;
    }
    if blocks > 10 || !cursor.end() {
        return Err(Reason::InvalidImage);
    }
    Ok(frame)
}
fn bit(index: u8) -> Result<u16, Reason> {
    1_u16
        .checked_shl(u32::from(index))
        .ok_or(Reason::ArithmeticOverflow)
}
fn quantization(value: &[u8], defined: &mut u16) -> Result<(), Reason> {
    let mut cursor = Cursor::new(value);
    if cursor.end() {
        return Err(Reason::InvalidImage);
    }
    while !cursor.end() {
        let descriptor = cursor.u8()?;
        let table = descriptor & 15;
        if descriptor >> 4 != 0 {
            return Err(Reason::UnsupportedCoding);
        }
        if table > 3 {
            return Err(Reason::InvalidImage);
        }
        if cursor.read(64)?.contains(&0) {
            return Err(Reason::InvalidImage);
        }
        *defined |= bit(table)?;
    }
    Ok(())
}
fn huffman_tables(value: &[u8], defined: &mut u16) -> Result<(), Reason> {
    let mut cursor = Cursor::new(value);
    if cursor.end() {
        return Err(Reason::InvalidImage);
    }
    while !cursor.end() {
        let descriptor = cursor.u8()?;
        let class = descriptor >> 4;
        let table = descriptor & 15;
        // T.81 tables B.3/B.5 allow only destinations 0/1 for baseline Huffman.
        if class > 1 || table > 1 {
            return Err(Reason::InvalidImage);
        }
        let counts = cursor.read(16)?;
        let mut symbols = 0_usize;
        let mut remaining = 1_i32;
        for count in counts {
            remaining = remaining
                .checked_mul(2)
                .and_then(|n| n.checked_sub(i32::from(*count)))
                .ok_or(Reason::InvalidImage)?;
            if remaining < 0 {
                return Err(Reason::InvalidImage);
            }
            symbols = symbols
                .checked_add(usize::from(*count))
                .ok_or(Reason::ArithmeticOverflow)?;
        }
        if remaining == 0 || symbols == 0 || symbols > 256 {
            return Err(Reason::InvalidImage);
        }
        for symbol in cursor.read(symbols)? {
            if class == 0 && *symbol > 11
                || class == 1
                    && ((*symbol & 15) > 10 || (*symbol & 15) == 0 && !matches!(*symbol, 0 | 0xf0))
            {
                return Err(Reason::InvalidImage);
            }
        }
        let index = class
            .checked_mul(4)
            .and_then(|n| n.checked_add(table))
            .ok_or(Reason::ArithmeticOverflow)?;
        *defined |= bit(index)?;
    }
    Ok(())
}
fn scan_header(value: &[u8], frame: &Frame, quant: u16, huffman: u16) -> Result<u8, Reason> {
    let mut cursor = Cursor::new(value);
    let count = cursor.u8()?;
    if count == 0 || count > frame.header.components {
        return Err(Reason::InvalidImage);
    }
    let mut mask = 0_u8;
    for _ in 0..count {
        let id = cursor.u8()?;
        let index = frame.ids[..usize::from(frame.header.components)]
            .iter()
            .position(|value| *value == id)
            .ok_or(Reason::InvalidImage)?;
        let flag = 1_u8
            .checked_shl(u32::try_from(index).map_err(|_| Reason::ArithmeticOverflow)?)
            .ok_or(Reason::ArithmeticOverflow)?;
        if mask & flag != 0 {
            return Err(Reason::InvalidImage);
        }
        mask |= flag;
        let selectors = cursor.u8()?;
        let dc = selectors >> 4;
        let ac = selectors & 15;
        if dc > 1
            || ac > 1
            || quant & bit(frame.quant[index])? == 0
            || huffman & bit(dc)? == 0
            || huffman & bit(ac.checked_add(4).ok_or(Reason::ArithmeticOverflow)?)? == 0
        {
            return Err(Reason::InvalidImage);
        }
    }
    if cursor.read(3)? != [0, 63, 0] || !cursor.end() {
        return Err(Reason::UnsupportedCoding);
    }
    Ok(mask)
}
fn entropy(cursor: &mut Cursor<'_>, restart_interval: u16) -> Result<(), Reason> {
    let mut bytes = 0_usize;
    let mut expected_restart = 0_u8;
    loop {
        let start = cursor.position();
        let value = cursor.u8()?;
        if value != 0xff {
            bytes = bytes.checked_add(1).ok_or(Reason::ArithmeticOverflow)?;
            continue;
        }
        let mut code = cursor.u8()?;
        let mut fill = false;
        while code == 0xff {
            fill = true;
            code = cursor.u8()?;
        }
        if code == 0 {
            if fill {
                return Err(Reason::InvalidImage);
            }
            bytes = bytes.checked_add(1).ok_or(Reason::ArithmeticOverflow)?;
            continue;
        }
        if (0xd0..=0xd7).contains(&code) {
            if restart_interval == 0 || code.checked_sub(0xd0) != Some(expected_restart) {
                return Err(Reason::InvalidImage);
            }
            expected_restart = expected_restart
                .checked_add(1)
                .ok_or(Reason::ArithmeticOverflow)?
                % 8;
            continue;
        }
        if bytes == 0 {
            return Err(Reason::InvalidImage);
        }
        cursor.set_position(start)?;
        return Ok(());
    }
}
