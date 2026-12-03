// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::passport::ErrorReason;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use std::fmt::{Display, Formatter};
use zeroize::{Zeroize, ZeroizeOnDrop};
const CHALLENGE_ID_LEN: usize = 16;
const MAX_DIGEST_LEN: usize = 64;
const SESSION_ID_FINGERPRINT_LEN: usize = 32;

#[derive(Clone, PartialEq, Eq, Hash, Zeroize, ZeroizeOnDrop)]
pub struct ChallengeId {
    bytes: [u8; CHALLENGE_ID_LEN],
}

impl ChallengeId {
    #[must_use]
    pub fn from_base64_or_hashed(value: &str) -> Self {
        if let Ok(decoded) = URL_SAFE_NO_PAD.decode(value.as_bytes())
            && decoded.len() == CHALLENGE_ID_LEN
        {
            let mut bytes = [0_u8; CHALLENGE_ID_LEN];
            bytes.copy_from_slice(decoded.as_slice());
            return Self { bytes };
        }

        let digest = Sha256::digest(value.as_bytes());
        let mut bytes = [0_u8; CHALLENGE_ID_LEN];
        bytes.copy_from_slice(&digest[..CHALLENGE_ID_LEN]);
        Self { bytes }
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; CHALLENGE_ID_LEN] {
        &self.bytes
    }
}

impl Display for ChallengeId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED_CHALLENGE_ID]")
    }
}

impl std::fmt::Debug for ChallengeId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED_CHALLENGE_ID]")
    }
}

#[derive(Clone, PartialEq, Eq, Hash, Zeroize, ZeroizeOnDrop)]
pub struct SessionIdFingerprint {
    bytes: [u8; SESSION_ID_FINGERPRINT_LEN],
}

impl SessionIdFingerprint {
    #[must_use]
    pub fn from_session_id(session_id: &str) -> Self {
        let digest = Sha256::digest(session_id.as_bytes());
        let mut bytes = [0_u8; SESSION_ID_FINGERPRINT_LEN];
        bytes.copy_from_slice(digest.as_slice());
        Self { bytes }
    }
}

impl Display for SessionIdFingerprint {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED_SESSION_ID_FINGERPRINT]")
    }
}

impl std::fmt::Debug for SessionIdFingerprint {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED_SESSION_ID_FINGERPRINT]")
    }
}

#[derive(Clone, PartialEq, Eq, Hash, Zeroize, ZeroizeOnDrop)]
pub struct DigestValue {
    bytes: [u8; MAX_DIGEST_LEN],
    len: u8,
}

impl DigestValue {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, ErrorReason> {
        if bytes.is_empty() || bytes.len() > MAX_DIGEST_LEN {
            return Err(ErrorReason::InvalidLength);
        }
        let mut out = [0_u8; MAX_DIGEST_LEN];
        out[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            bytes: out,
            len: u8::try_from(bytes.len()).map_err(|_| ErrorReason::InvalidLength)?,
        })
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl Display for DigestValue {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED_DIGEST]")
    }
}

impl std::fmt::Debug for DigestValue {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED_DIGEST]")
    }
}
