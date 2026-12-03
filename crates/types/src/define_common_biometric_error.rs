// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use thiserror::Error;
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum CommonBiometricErrorReason {
    #[error("invalid common-block DER framing")]
    Der,
    #[error("unexpected common-block tag")]
    Tag,
    #[error("missing common-block field")]
    MissingField,
    #[error("duplicate common-block field")]
    DuplicateField,
    #[error("invalid common-block field order")]
    FieldOrder,
    #[error("unknown nonextensible common-block field")]
    UnknownField,
    #[error("invalid common-block integer")]
    Integer,
    #[error("common-block value outside its range")]
    Range,
    #[error("unsupported biometric generation")]
    UnsupportedVersion,
    #[error("invalid calendar date")]
    Calendar,
    #[error("invalid common-block choice")]
    Choice,
    #[error("unrecognized base enumeration code")]
    EnumCode,
    #[error("choice conflicts with the selected application profile")]
    Profile,
    #[error("common-block byte budget exceeded")]
    TooLarge,
    #[error("common-block item budget exceeded")]
    ListLimit,
    #[error("common-block octet budget exceeded")]
    OctetLimit,
    #[error("allocation failed")]
    Allocation,
    #[error("common-block arithmetic overflow")]
    Arithmetic,
}
