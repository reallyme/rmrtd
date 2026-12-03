// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::passport::ErrorReason;
use std::fmt::{Display, Formatter};
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop};
const SKI_LEN: usize = 20;
const SHA256_LEN: usize = 32;
const SERIAL_MAX_LEN: usize = 20;
const COUNTRY_CODE3_LEN: usize = 3;

/// Error paths retain a fixed label because configured file names can contain PII.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TrustStorePath;
impl TrustStorePath {
    pub fn from_path(_path: &Path) -> Self {
        Self
    }
}
impl Display for TrustStorePath {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED_PATH]")
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SkiBytes {
    inner: [u8; SKI_LEN],
}

impl SkiBytes {
    pub fn from_slice(input: &[u8]) -> Result<Self, ErrorReason> {
        if input.len() != SKI_LEN {
            return Err(ErrorReason::InvalidLength);
        }
        let mut inner = [0_u8; SKI_LEN];
        inner.copy_from_slice(input);
        Ok(Self { inner })
    }

    #[must_use]
    pub fn as_array(&self) -> &[u8; SKI_LEN] {
        &self.inner
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.inner
    }
}

impl Display for SkiBytes {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        for byte in self.inner {
            write!(f, "{byte:02X}")?;
        }
        Ok(())
    }
}

impl std::fmt::Debug for SkiBytes {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        Display::fmt(self, f)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FingerprintSha256 {
    inner: [u8; SHA256_LEN],
}

impl FingerprintSha256 {
    pub fn from_slice(input: &[u8]) -> Result<Self, ErrorReason> {
        if input.len() != SHA256_LEN {
            return Err(ErrorReason::InvalidLength);
        }
        let mut inner = [0_u8; SHA256_LEN];
        inner.copy_from_slice(input);
        Ok(Self { inner })
    }

    #[must_use]
    pub fn as_array(&self) -> &[u8; SHA256_LEN] {
        &self.inner
    }
}

impl Display for FingerprintSha256 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        for byte in self.inner {
            write!(f, "{byte:02X}")?;
        }
        Ok(())
    }
}

impl std::fmt::Debug for FingerprintSha256 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        Display::fmt(self, f)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IssuerHashSha256 {
    inner: [u8; SHA256_LEN],
}

impl IssuerHashSha256 {
    pub fn from_slice(input: &[u8]) -> Result<Self, ErrorReason> {
        if input.len() != SHA256_LEN {
            return Err(ErrorReason::InvalidLength);
        }
        let mut inner = [0_u8; SHA256_LEN];
        inner.copy_from_slice(input);
        Ok(Self { inner })
    }

    #[must_use]
    pub fn as_array(&self) -> &[u8; SHA256_LEN] {
        &self.inner
    }
}

impl Display for IssuerHashSha256 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        for byte in self.inner {
            write!(f, "{byte:02X}")?;
        }
        Ok(())
    }
}

impl std::fmt::Debug for IssuerHashSha256 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        Display::fmt(self, f)
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Zeroize, ZeroizeOnDrop)]
pub struct SerialBytes {
    bytes: [u8; SERIAL_MAX_LEN],
    len: u8,
}

impl SerialBytes {
    pub fn from_slice(input: &[u8]) -> Result<Self, ErrorReason> {
        if input.is_empty() || input.len() > SERIAL_MAX_LEN {
            return Err(ErrorReason::InvalidLength);
        }
        let len = u8::try_from(input.len()).map_err(|_| ErrorReason::InvalidLength)?;
        let mut bytes = [0_u8; SERIAL_MAX_LEN];
        bytes[..input.len()].copy_from_slice(input);
        Ok(Self { bytes, len })
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl Display for SerialBytes {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        for byte in self.as_slice() {
            write!(f, "{byte:02X}")?;
        }
        Ok(())
    }
}

impl std::fmt::Debug for SerialBytes {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED_SERIAL]")
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CountryCode3 {
    inner: [u8; COUNTRY_CODE3_LEN],
}

impl CountryCode3 {
    pub fn from_ascii(input: &[u8]) -> Result<Self, ErrorReason> {
        if input.len() != COUNTRY_CODE3_LEN {
            return Err(ErrorReason::InvalidLength);
        }
        if !input.iter().all(u8::is_ascii_uppercase) {
            return Err(ErrorReason::InvalidInput);
        }
        let mut inner = [0_u8; COUNTRY_CODE3_LEN];
        inner.copy_from_slice(input);
        Ok(Self { inner })
    }

    #[must_use]
    pub fn as_array(&self) -> &[u8; COUNTRY_CODE3_LEN] {
        &self.inner
    }
}

impl Display for CountryCode3 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let code = std::str::from_utf8(self.inner.as_slice()).map_err(|_| std::fmt::Error)?;
        f.write_str(code)
    }
}

impl std::fmt::Debug for CountryCode3 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        Display::fmt(self, f)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixTimeSeconds(i64);

impl UnixTimeSeconds {
    #[must_use]
    pub fn new(seconds: i64) -> Self {
        Self(seconds)
    }

    #[must_use]
    pub fn as_i64(self) -> i64 {
        self.0
    }
}

impl Display for UnixTimeSeconds {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::fmt::Debug for UnixTimeSeconds {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        Display::fmt(self, f)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DscResolutionMethod {
    ByAkiToSki,
    BySignerSkiExtension,
    ByIssuerAndSerialFallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CrlFreshness {
    Fresh,
    Stale,
    NextUpdateMissing,
    ThisUpdateInFuture,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RevocationStatus {
    NotRevoked,
    Revoked,
    Indeterminate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RevocationIndeterminateReason {
    CrlUnavailable,
    CrlStale,
    DscResolutionFailed,
    PolicyDenied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TruststoreIndexKind {
    DscBySki,
    CrlByIssuer,
    CrlRevokedByIssuer,
    ProtobufV1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TruststoreArtifactKind {
    MasterListPem,
    DscDer,
    CrlDer,
}
