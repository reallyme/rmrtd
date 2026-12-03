// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use thiserror::Error;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SecurityInfoErrorReason {
    #[error("invalid DER framing or primitive encoding")]
    Der,
    #[error("security information exceeds local byte budget")]
    Size,
    #[error("security information count exceeds local budget")]
    Count,
    #[error("invalid security information fields")]
    Structure,
    #[error("unsupported protocol version")]
    Version,
    #[error("invalid unsigned identifier")]
    Identifier,
    #[error("missing required parameter identifier")]
    MissingParameter,
    #[error("reserved or incompatible parameter identifier")]
    Parameter,
    #[error("protocol and key agreement disagree")]
    Agreement,
    #[error("unsupported signature algorithm")]
    Signature,
    #[error("invalid EF.CVCA reference")]
    FileReference,
    #[error("invalid domain parameters")]
    Domain,
    #[error("domain parameters are not in the trusted registry")]
    UnknownDomain,
    #[error("named or implicit parameters cannot be used in the MRTD profile")]
    DomainEncoding,
    #[error("invalid public key")]
    Key,
    #[error("conflicting security information identifier")]
    DuplicateIdentifier,
    #[error("unresolved security information reference")]
    MissingReference,
    #[error("algorithm rejected by caller policy")]
    AlgorithmPolicy,
    #[error("unknown security information rejected by caller policy")]
    UnknownProtocol,
    #[error("allocation failed")]
    Allocation,
    #[error("arithmetic overflow")]
    Arithmetic,
}
