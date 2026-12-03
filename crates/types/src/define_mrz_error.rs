// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use thiserror::Error;
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum MrzErrorReason {
    #[error("invalid date field")]
    InvalidDate,
    #[error("invalid sex code")]
    InvalidSex,
    #[error("invalid name field")]
    InvalidName,
    #[error("invalid document number")]
    InvalidDocumentNumber,
    #[error("unknown issuer or nationality code")]
    UnknownCountry,
    #[error("duplicate MRZ field")]
    DuplicateField,
    #[error("unexpected DG1 field")]
    UnexpectedField,
    #[error("invalid date policy")]
    InvalidPolicy,
    #[error("invalid text framing")]
    InvalidTextFraming,
    #[error("arithmetic overflow")]
    ArithmeticOverflow,
}
