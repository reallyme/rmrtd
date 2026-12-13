// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{CardErrorReason as R, SHORT_DATA_BYTES, SHORT_EXPECTED_BYTES};
use crate::security::secure_messaging::{CommandApduView, ExpectedLength};
use rmrtd_types::SensitiveBytes;
use zeroize::Zeroizing;
/// Corrected-Le recovery is restricted further to read/get-response commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeRecovery {
    Never,
    ReadOnly,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandDelivery {
    Single,
    IndicatedChaining,
}
pub struct CardCommand<'a> {
    pub(super) view: CommandApduView<'a>,
    pub(super) recovery: ExchangeRecovery,
    pub(super) delivery: CommandDelivery,
}
impl<'a> CardCommand<'a> {
    pub fn new(
        header: [u8; 4],
        data: &'a [u8],
        expected: Option<ExpectedLength>,
        recovery: ExchangeRecovery,
        delivery: CommandDelivery,
    ) -> Result<Self, R> {
        Ok(Self {
            view: CommandApduView::new(header, data, expected)?,
            recovery,
            delivery,
        })
    }
    pub fn encoded(&self) -> Result<SensitiveBytes, R> {
        encode(&self.view)
    }
}
impl std::fmt::Debug for CardCommand<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CardCommand([REDACTED])")
    }
}
pub(super) fn encode(view: &CommandApduView<'_>) -> Result<SensitiveBytes, R> {
    let capacity = view
        .data()
        .len()
        .checked_add(super::COMMAND_ENCODING_OVERHEAD)
        .ok_or(R::Arithmetic)?;
    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve_exact(capacity).map_err(|_| R::Allocation)?;
    out.extend_from_slice(&view.header());
    let expected = view.expected_length().map(ExpectedLength::value);
    let extended =
        view.data().len() > SHORT_DATA_BYTES || expected.is_some_and(|v| v > SHORT_EXPECTED_BYTES);
    if !view.data().is_empty() {
        if extended {
            out.push(0);
            out.extend_from_slice(
                &u16::try_from(view.data().len())
                    .map_err(|_| R::Bounds)?
                    .to_be_bytes(),
            );
        } else {
            out.push(u8::try_from(view.data().len()).map_err(|_| R::Bounds)?);
        }
        out.extend_from_slice(view.data());
    }
    if let Some(value) = expected {
        let bytes = value.to_be_bytes();
        if extended {
            if view.data().is_empty() {
                out.push(0);
            }
            out.extend_from_slice(&bytes[2..]);
        } else {
            out.push(bytes[3]);
        }
    }
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *out)))
}
