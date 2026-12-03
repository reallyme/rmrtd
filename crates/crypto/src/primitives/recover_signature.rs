// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{DigestAlgorithm, PrimitiveErrorReason as Reason};
pub struct RecoveredMessageView<'a> {
    message: &'a [u8],
    digest: &'a [u8],
    algorithm: DigestAlgorithm,
}
impl<'a> RecoveredMessageView<'a> {
    pub fn message(&self) -> &'a [u8] {
        self.message
    }
    pub fn digest(&self) -> &'a [u8] {
        self.digest
    }
    pub fn algorithm(&self) -> DigestAlgorithm {
        self.algorithm
    }
    pub fn verify_unrecovered(&self, unrecovered: &[u8]) -> Result<(), Reason> {
        let actual = super::digest_parts(self.algorithm, &[self.message, unrecovered])?;
        if !crate::ct_eq(&actual, self.digest) {
            return Err(Reason::RecoveryDigest);
        }
        Ok(())
    }
}
/// Parse the partial-message recovery representation. RSA verification,
/// issuer trust and the challenge's origin/lifetime remain separate checks.
pub fn recover_partial_message(
    raw: &[u8],
    algorithm: DigestAlgorithm,
) -> Result<RecoveredMessageView<'_>, Reason> {
    if raw.len() > super::MAX_INTEGER_BYTES {
        return Err(Reason::Size);
    }
    let first = *raw.first().ok_or(Reason::Length)?;
    let trailer = match raw.last() {
        Some(0xBC) => 1,
        Some(0xCC) => {
            let id = raw
                .get(raw.len().checked_sub(2).ok_or(Reason::RecoveryTrailer)?)
                .ok_or(Reason::RecoveryTrailer)?;
            let expected = match algorithm {
                DigestAlgorithm::Sha1 => 0x33,
                DigestAlgorithm::Sha224 => 0x38,
                DigestAlgorithm::Sha256 => 0x34,
                DigestAlgorithm::Sha384 => 0x36,
                DigestAlgorithm::Sha512 => 0x35,
            };
            if *id != expected {
                return Err(Reason::RecoveryTrailer);
            }
            2
        }
        _ => return Err(Reason::RecoveryTrailer),
    };
    let digest_start = raw
        .len()
        .checked_sub(trailer)
        .and_then(|n| n.checked_sub(algorithm.output_bytes()))
        .ok_or(Reason::Length)?;
    let message_start = match first {
        0x6A => 1,
        0x6B => {
            let body = raw.get(1..digest_start).ok_or(Reason::RecoveryHeader)?;
            let delimiter = body
                .iter()
                .position(|b| *b != 0xBB)
                .ok_or(Reason::RecoveryHeader)?;
            if body[delimiter] != 0xBA {
                return Err(Reason::RecoveryHeader);
            }
            delimiter.checked_add(2).ok_or(Reason::Arithmetic)?
        }
        _ => return Err(Reason::RecoveryHeader),
    };
    if message_start >= digest_start {
        return Err(Reason::Length);
    }
    let end = raw.len().checked_sub(trailer).ok_or(Reason::Arithmetic)?;
    Ok(RecoveredMessageView {
        message: &raw[message_start..digest_start],
        digest: &raw[digest_start..end],
        algorithm,
    })
}
impl std::fmt::Debug for RecoveredMessageView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveredMessageView([REDACTED])")
    }
}
