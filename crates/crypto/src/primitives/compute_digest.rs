// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{MAX_PRIMITIVE_BYTES, PrimitiveErrorReason as Reason};
use rmrtd_types::SensitiveBytes;
use sha1::Sha1;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};
use zeroize::Zeroizing;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestAlgorithm {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}
impl DigestAlgorithm {
    pub fn from_oid(oid: &[u8]) -> Result<Self, Reason> {
        match oid {
            [43, 14, 3, 2, 26] => Ok(Self::Sha1),
            [96, 134, 72, 1, 101, 3, 4, 2, 4] => Ok(Self::Sha224),
            [96, 134, 72, 1, 101, 3, 4, 2, 1] => Ok(Self::Sha256),
            [96, 134, 72, 1, 101, 3, 4, 2, 2] => Ok(Self::Sha384),
            [96, 134, 72, 1, 101, 3, 4, 2, 3] => Ok(Self::Sha512),
            _ => Err(Reason::Unsupported),
        }
    }

    pub fn output_bytes(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha224 => 28,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
    pub fn oid(self) -> &'static str {
        match self {
            Self::Sha1 => "1.3.14.3.2.26",
            Self::Sha224 => "2.16.840.1.101.3.4.2.4",
            Self::Sha256 => "2.16.840.1.101.3.4.2.1",
            Self::Sha384 => "2.16.840.1.101.3.4.2.2",
            Self::Sha512 => "2.16.840.1.101.3.4.2.3",
        }
    }
}
pub fn digest_parts(algorithm: DigestAlgorithm, parts: &[&[u8]]) -> Result<SensitiveBytes, Reason> {
    if parts.len() > 64 {
        return Err(Reason::Size);
    }
    let length = parts.iter().try_fold(0_usize, |n, part| {
        n.checked_add(part.len()).ok_or(Reason::Arithmetic)
    })?;
    if length > MAX_PRIMITIVE_BYTES {
        return Err(Reason::Size);
    }
    fn hash<D: Digest>(parts: &[&[u8]]) -> Result<SensitiveBytes, Reason> {
        let mut state = D::new();
        for part in parts {
            state.update(part);
        }
        let digest = Zeroizing::new(state.finalize());
        super::octets::copy(&digest)
    }
    match algorithm {
        DigestAlgorithm::Sha1 => hash::<Sha1>(parts),
        DigestAlgorithm::Sha224 => hash::<Sha224>(parts),
        DigestAlgorithm::Sha256 => hash::<Sha256>(parts),
        DigestAlgorithm::Sha384 => hash::<Sha384>(parts),
        DigestAlgorithm::Sha512 => hash::<Sha512>(parts),
    }
}
