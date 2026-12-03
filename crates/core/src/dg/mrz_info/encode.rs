// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{ParsedMrz, parse_mrz};
use crate::dg::dg1::{DG1_MRZ_TAG, DG1_TAG, require_lds1_layout};
use crate::dg::encoding::{LdsEncode, encode_lds_envelope};
use crate::errors::{DataGroupValidationError, MrzErrorReason};
use crate::memory::SensitiveBytes;
use zeroize::Zeroizing;
impl ParsedMrz {
    /// Lossless export. Raw received fields remain distinct from display projections.
    pub fn encode_mrz(&self) -> SensitiveBytes {
        self.raw.clone()
    }
    pub fn encode_dg1(&self) -> Result<SensitiveBytes, DataGroupValidationError> {
        require_lds1_layout(self.document_type())?;
        let child = encode_lds_envelope(DG1_MRZ_TAG, &self.raw)?;
        encode_lds_envelope(DG1_TAG, &child)
    }
}
impl LdsEncode for ParsedMrz {
    type Error = DataGroupValidationError;
    fn encode_lds(&self) -> Result<SensitiveBytes, Self::Error> {
        self.encode_dg1()
    }
}
/// Text adapter accepts exact compact lines or explicit LF/CRLF-separated lines.
/// OCR cleanup, whitespace trimming and case repair require a separate caller policy.
pub fn parse_mrz_text(text: &str) -> Result<ParsedMrz, DataGroupValidationError> {
    const MAX_TEXT_BYTES: usize = 96;
    if text.len() > MAX_TEXT_BYTES {
        return Err(MrzErrorReason::InvalidTextFraming.into());
    }
    if !text.contains('\n') {
        return parse_mrz(text.as_bytes());
    }
    let without_final = text.strip_suffix('\n').unwrap_or(text);
    let lines: Vec<_> = without_final
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect();
    let valid = match lines.as_slice() {
        [a, b, c] => a.len() == 30 && b.len() == 30 && c.len() == 30,
        [a, b] => a.len() == b.len() && matches!(a.len(), 36 | 44),
        _ => false,
    };
    if !valid {
        return Err(MrzErrorReason::InvalidTextFraming.into());
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(90));
    for line in lines {
        bytes.extend_from_slice(line.as_bytes());
    }
    parse_mrz(&bytes)
}
