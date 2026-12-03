// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use thiserror::Error;

pub use rmrtd_proto::IssuanceCodecErrorReason;

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("issuance codec failure")]
pub struct IssuanceCodecError {
    pub reason: IssuanceCodecErrorReason,
}

impl From<IssuanceCodecErrorReason> for IssuanceCodecError {
    fn from(reason: IssuanceCodecErrorReason) -> Self {
        Self { reason }
    }
}
