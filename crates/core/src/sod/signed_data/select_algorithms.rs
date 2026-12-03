// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::CmsErrorReason as Reason;
use super::fields::{absent_or_null, algorithm};
use crate::parsing::asn1::DerValue;
// Algorithm identifiers are public vocabulary; received evidence stays protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmsDigest {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}
impl CmsDigest {
    pub fn from_oid(oid: &[u8]) -> Result<Self, Reason> {
        rmrtd_crypto::primitives::DigestAlgorithm::from_oid(oid)
            .map(Self::from)
            .map_err(|_| Reason::DigestAlgorithm)
    }
    pub fn oid(self) -> &'static str {
        rmrtd_crypto::primitives::DigestAlgorithm::from(self).oid()
    }
    pub fn length(self) -> usize {
        rmrtd_crypto::primitives::DigestAlgorithm::from(self).output_bytes()
    }

    pub fn parse(raw: &[u8]) -> Result<Self, Reason> {
        let (oid, params) = algorithm(DerValue::parse(raw).map_err(|_| Reason::Der)?)?;
        absent_or_null(params)?;
        Self::from_oid(oid)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PssParameters {
    pub hash: CmsDigest,
    pub mgf_hash: CmsDigest,
    pub salt_length: u32,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmsSignature {
    RsaPkcs1(CmsDigest),
    Ecdsa(CmsDigest),
    RsaPss(PssParameters),
}
impl CmsSignature {
    pub fn digest(self) -> CmsDigest {
        match self {
            Self::RsaPkcs1(d) | Self::Ecdsa(d) => d,
            Self::RsaPss(p) => p.hash,
        }
    }
    pub fn parse(raw: &[u8], digest: CmsDigest) -> Result<Self, Reason> {
        let (oid, params) = algorithm(DerValue::parse(raw).map_err(|_| Reason::Der)?)?;
        let signature = match oid {
            [42, 134, 72, 134, 247, 13, 1, 1, 10] => {
                Self::RsaPss(pss(params.ok_or(Reason::PssParameters)?)?)
            }
            [42, 134, 72, 134, 247, 13, 1, 1, kind @ (1 | 5 | 11..=14)] => {
                absent_or_null(params)?;
                Self::RsaPkcs1(match kind {
                    1 => digest,
                    5 => CmsDigest::Sha1,
                    14 => CmsDigest::Sha224,
                    11 => CmsDigest::Sha256,
                    12 => CmsDigest::Sha384,
                    _ => CmsDigest::Sha512,
                })
            }
            [42, 134, 72, 206, 61, 4, 1] => {
                // RFC 3278 8.1 used NULL; RFC 5753 7.1.3 requires absence.
                // Parsing retains both; the explicit legacy policy gates NULL.
                absent_or_null(params)?;
                Self::Ecdsa(CmsDigest::Sha1)
            }
            [42, 134, 72, 206, 61, 4, 3, kind @ (1..=4)] => {
                if params.is_some() {
                    return Err(Reason::Parameters);
                }
                Self::Ecdsa(match kind {
                    1 => CmsDigest::Sha224,
                    2 => CmsDigest::Sha256,
                    3 => CmsDigest::Sha384,
                    _ => CmsDigest::Sha512,
                })
            }
            _ => return Err(Reason::SignatureAlgorithm),
        };
        if signature.digest() != digest {
            return Err(Reason::DigestMismatch);
        }
        Ok(signature)
    }
}
fn pss(value: DerValue<'_>) -> Result<PssParameters, Reason> {
    let parsed = rmrtd_crypto::primitives::PssParameters::parse(value.encoded())?;
    Ok(PssParameters {
        hash: parsed.hash.into(),
        mgf_hash: parsed.mgf_hash.into(),
        salt_length: parsed.salt_length,
    })
}

impl From<rmrtd_crypto::primitives::DigestAlgorithm> for CmsDigest {
    fn from(value: rmrtd_crypto::primitives::DigestAlgorithm) -> Self {
        match value {
            rmrtd_crypto::primitives::DigestAlgorithm::Sha1 => Self::Sha1,
            rmrtd_crypto::primitives::DigestAlgorithm::Sha224 => Self::Sha224,
            rmrtd_crypto::primitives::DigestAlgorithm::Sha256 => Self::Sha256,
            rmrtd_crypto::primitives::DigestAlgorithm::Sha384 => Self::Sha384,
            rmrtd_crypto::primitives::DigestAlgorithm::Sha512 => Self::Sha512,
        }
    }
}
