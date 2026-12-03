// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{PaceErrorReason as Reason, wire};
use rmrtd_types::SensitiveBytes;

/// Unverified terminal-authentication routing hints. PACE authentication tokens
/// cover public keys, not these references; CVC trust remains a separate check.
pub struct PaceAuthorityReferences {
    current: Option<SensitiveBytes>,
    previous: Option<SensitiveBytes>,
}
impl PaceAuthorityReferences {
    pub(super) fn new(current: Option<&[u8]>, previous: Option<&[u8]>) -> Result<Self, Reason> {
        Ok(Self {
            current: current
                .map(|value| wire::concatenate(&[value]))
                .transpose()?,
            previous: previous
                .map(|value| wire::concatenate(&[value]))
                .transpose()?,
        })
    }
    pub fn current(&self) -> Option<&[u8]> {
        self.current.as_deref()
    }
    pub fn previous(&self) -> Option<&[u8]> {
        self.previous.as_deref()
    }
}
impl zeroize::ZeroizeOnDrop for PaceAuthorityReferences {}
impl std::fmt::Debug for PaceAuthorityReferences {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PaceAuthorityReferences([REDACTED])")
    }
}
