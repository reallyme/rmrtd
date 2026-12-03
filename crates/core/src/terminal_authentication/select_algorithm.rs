// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::TaErrorReason as R;
use rmrtd_crypto::primitives::{DigestAlgorithm, SignatureScheme};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaPolicy {
    /// ICAO signature/key profile and country-prefixed reference sequences.
    Icao,
    /// EU EAC reference syntax with SHA-256 or stronger, RSA >=2048 bits.
    ModernEac,
    /// Explicit historical EAC RSA sizes and SHA-1 interoperability.
    AllowReducedStrength,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaAlgorithm {
    RsaPkcs1Sha1,
    RsaPkcs1Sha256,
    RsaPssSha1,
    RsaPssSha256,
    RsaPkcs1Sha512,
    RsaPssSha512,
    EcdsaSha1,
    EcdsaSha224,
    EcdsaSha256,
    EcdsaSha384,
    EcdsaSha512,
}
impl TaAlgorithm {
    pub fn from_oid_value(value: &[u8]) -> Result<Self, R> {
        // ICAO 9303-11 9.2.9 and BSI TR-03110-3 A.1.1.3.
        let [4, 0, 127, 0, 7, 2, 2, 2, family, suite] = value else {
            return Err(R::Algorithm);
        };
        match (family, suite) {
            (1, 1) => Ok(Self::RsaPkcs1Sha1),
            (1, 2) => Ok(Self::RsaPkcs1Sha256),
            (1, 3) => Ok(Self::RsaPssSha1),
            (1, 4) => Ok(Self::RsaPssSha256),
            (1, 5) => Ok(Self::RsaPkcs1Sha512),
            (1, 6) => Ok(Self::RsaPssSha512),
            (2, 1) => Ok(Self::EcdsaSha1),
            (2, 2) => Ok(Self::EcdsaSha224),
            (2, 3) => Ok(Self::EcdsaSha256),
            (2, 4) => Ok(Self::EcdsaSha384),
            (2, 5) => Ok(Self::EcdsaSha512),
            _ => Err(R::Algorithm),
        }
    }
    pub fn is_ec(self) -> bool {
        matches!(
            self,
            Self::EcdsaSha1
                | Self::EcdsaSha224
                | Self::EcdsaSha256
                | Self::EcdsaSha384
                | Self::EcdsaSha512
        )
    }
    pub fn digest(self) -> DigestAlgorithm {
        match self {
            Self::RsaPkcs1Sha1 | Self::RsaPssSha1 | Self::EcdsaSha1 => DigestAlgorithm::Sha1,
            Self::EcdsaSha224 => DigestAlgorithm::Sha224,
            Self::RsaPkcs1Sha256 | Self::RsaPssSha256 | Self::EcdsaSha256 => {
                DigestAlgorithm::Sha256
            }
            Self::EcdsaSha384 => DigestAlgorithm::Sha384,
            Self::RsaPkcs1Sha512 | Self::RsaPssSha512 | Self::EcdsaSha512 => {
                DigestAlgorithm::Sha512
            }
        }
    }
    pub(super) fn check(self, policy: TaPolicy) -> Result<(), R> {
        if policy != TaPolicy::AllowReducedStrength && self.digest() == DigestAlgorithm::Sha1 {
            return Err(R::Policy);
        }
        if policy == TaPolicy::Icao && matches!(self, Self::RsaPkcs1Sha256 | Self::RsaPkcs1Sha512) {
            return Err(R::Policy);
        }
        Ok(())
    }
    pub(super) fn scheme(self) -> Result<SignatureScheme, R> {
        let hash = self.digest();
        Ok(match self {
            Self::RsaPkcs1Sha1 | Self::RsaPkcs1Sha256 | Self::RsaPkcs1Sha512 => {
                SignatureScheme::RsaPkcs1(hash)
            }
            Self::RsaPssSha1 | Self::RsaPssSha256 | Self::RsaPssSha512 => SignatureScheme::RsaPss {
                hash,
                mgf_hash: hash,
                salt_length: u32::try_from(hash.output_bytes()).map_err(|_| R::Arithmetic)?,
            },
            _ => SignatureScheme::Ecdsa(hash),
        })
    }
}
