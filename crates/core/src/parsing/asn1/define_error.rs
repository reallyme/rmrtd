// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::{BerTlvErrorReason, DataGroupValidationError};
use thiserror::Error;
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("ASN.1 capability failure: {0}")]
pub struct Asn1Error(pub Asn1ErrorReason);
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum Asn1ErrorReason {
    #[error("invalid framing: {0}")]
    Framing(BerTlvErrorReason),
    #[error("empty input")]
    EmptyInput,
    #[error("unexpected tag class, number or form")]
    TagMismatch,
    #[error("integer outside supported representation")]
    IntegerRange,
    #[error("duplicate tag identity")]
    DuplicateTag,
    #[error("unknown field")]
    UnknownField,
    #[error("universal field is not a tagged field")]
    UntaggedField,
    #[error("invalid structural input")]
    InvalidStructure,
    #[error("invalid schema policy")]
    InvalidPolicy,
}
impl From<DataGroupValidationError> for Asn1Error {
    fn from(error: DataGroupValidationError) -> Self {
        Self(match error {
            DataGroupValidationError::BerTlv(reason) => Asn1ErrorReason::Framing(reason),
            DataGroupValidationError::EmptyPayload => Asn1ErrorReason::EmptyInput,
            _ => Asn1ErrorReason::InvalidStructure,
        })
    }
}
pub(super) fn fail(reason: BerTlvErrorReason) -> Asn1Error {
    Asn1Error(Asn1ErrorReason::Framing(reason))
}
