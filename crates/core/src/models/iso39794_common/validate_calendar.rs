// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::wire::{self, Budget, Field, Fields};
use crate::errors::CommonBiometricErrorReason as R;
use time::{Date, Month};
use zeroize::Zeroize;
pub struct DateTimeView<'a> {
    raw: &'a [u8],
    parts: [Option<u16>; 7],
}
impl<'a> DateTimeView<'a> {
    pub(super) fn parse(field: Field<'a>, budget: &mut Budget) -> Result<Self, R> {
        let fields = Fields::parse(field, &[false; 7], false, budget)?;
        let mut result = Self {
            raw: field.raw,
            parts: [None; 7],
        };
        result.parts[0] =
            Some(u16::try_from(wire::range(fields.required(0)?, 0, 9999)?).map_err(|_| R::Range)?);
        for (index, (minimum, maximum)) in [(1, 12), (1, 31), (0, 23), (0, 59), (0, 59), (0, 999)]
            .into_iter()
            .enumerate()
        {
            let n = index.checked_add(1).ok_or(R::Arithmetic)?;
            if let Some(field) = fields.get(u32::try_from(n).map_err(|_| R::Arithmetic)?) {
                result.parts[n] = Some(
                    u16::try_from(wire::range(field, minimum, maximum)?).map_err(|_| R::Range)?,
                );
            }
        }
        // ISO/IEC 39794-1 DateTimeBlock makes each component independently OPTIONAL.
        // Validate a complete date without inventing values for absent components.
        if let [Some(year), Some(month), Some(day), ..] = result.parts {
            let month = Month::try_from(u8::try_from(month).map_err(|_| R::Calendar)?)
                .map_err(|_| R::Calendar)?;
            let day = u8::try_from(day).map_err(|_| R::Calendar)?;
            Date::from_calendar_date(i32::from(year), month, day).map_err(|_| R::Calendar)?;
        }
        Ok(result)
    }
    pub fn encoded(&self) -> &'a [u8] {
        self.raw
    }
    pub fn year(&self) -> u16 {
        self.parts[0].unwrap_or(0)
    }
    pub fn month(&self) -> Option<u16> {
        self.parts[1]
    }
    pub fn day(&self) -> Option<u16> {
        self.parts[2]
    }
    pub fn hour(&self) -> Option<u16> {
        self.parts[3]
    }
    pub fn minute(&self) -> Option<u16> {
        self.parts[4]
    }
    pub fn second(&self) -> Option<u16> {
        self.parts[5]
    }
    pub fn millisecond(&self) -> Option<u16> {
        self.parts[6]
    }
    pub fn components(&self) -> &[Option<u16>; 7] {
        &self.parts
    }
}
impl Drop for DateTimeView<'_> {
    fn drop(&mut self) {
        self.parts.zeroize();
    }
}
impl zeroize::ZeroizeOnDrop for DateTimeView<'_> {}
impl std::fmt::Debug for DateTimeView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DateTimeView([REDACTED])")
    }
}
