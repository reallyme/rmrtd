// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::BiometricErrorReason as Reason;
use zeroize::Zeroizing;
fn pair(byte: u8) -> Result<u32, Reason> {
    let high = byte >> 4;
    let low = byte & 15;
    if high > 9 || low > 9 {
        return Err(Reason::HeaderDate);
    }
    Ok(u32::from(high) * 10 + u32::from(low))
}
fn date(value: &[u8]) -> Result<(), Reason> {
    if value.len() != 4 {
        return Err(Reason::HeaderDate);
    }
    let mut fields = Zeroizing::new([0_u32; 3]);
    fields[0] = pair(value[0])? * 100 + pair(value[1])?;
    fields[1] = pair(value[2])?;
    fields[2] = pair(value[3])?;
    let days = match fields[1] {
        4 | 6 | 9 | 11 => 30,
        2 if fields[0].is_multiple_of(400)
            || fields[0].is_multiple_of(4) && !fields[0].is_multiple_of(100) =>
        {
            29
        }
        2 => 28,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => return Err(Reason::HeaderDate),
    };
    if fields[0] == 0 || fields[2] == 0 || fields[2] > days {
        return Err(Reason::HeaderDate);
    }
    Ok(())
}
pub(super) fn creation(value: &[u8]) -> Result<(), Reason> {
    if value.len() != 7 {
        return Err(Reason::HeaderLength);
    }
    date(&value[..4])?;
    if pair(value[4])? > 23 || pair(value[5])? > 59 || pair(value[6])? > 59 {
        return Err(Reason::HeaderDate);
    }
    Ok(())
}
pub(super) fn validity(value: &[u8]) -> Result<(), Reason> {
    if value.len() != 8 {
        return Err(Reason::HeaderLength);
    }
    date(&value[..4])?;
    date(&value[4..])?;
    if value[..4] > value[4..] {
        return Err(Reason::HeaderDate);
    }
    Ok(())
}
