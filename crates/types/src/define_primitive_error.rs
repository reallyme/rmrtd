// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use thiserror::Error;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PrimitiveErrorReason {
    #[error("primitive input exceeds local resource limits")]
    Size,
    #[error("primitive input is empty or has invalid length")]
    Length,
    #[error("primitive arithmetic overflow")]
    Arithmetic,
    #[error("primitive allocation failed")]
    Allocation,
    #[error("unsupported algorithm or domain")]
    Unsupported,
    #[error("algorithm rejected by policy")]
    Policy,
    #[error("noncanonical integer encoding")]
    Integer,
    #[error("integer does not fit the requested width")]
    Width,
    #[error("invalid DER encoding")]
    Der,
    #[error("invalid signature representation")]
    SignatureEncoding,
    #[error("invalid signature scalar")]
    Scalar,
    #[error("invalid method-2 padding")]
    Padding,
    #[error("invalid recovery header or padding")]
    RecoveryHeader,
    #[error("invalid recovery trailer")]
    RecoveryTrailer,
    #[error("recovery digest mismatch")]
    RecoveryDigest,
    #[error("invalid elliptic curve point")]
    Point,
    #[error("invalid or incompatible domain")]
    Domain,
    #[error("invalid public key")]
    PublicKey,
    #[error("cryptographic verification failed")]
    Verification,
    #[error("cryptographic provider failed")]
    Provider,
}
