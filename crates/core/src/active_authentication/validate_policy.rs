// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::AaErrorReason as R;
use rmrtd_crypto::active_authentication::AaKeyParameters;
use rmrtd_crypto::primitives::DigestAlgorithm;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AaPolicy {
    ModernOnly,
    AllowReducedStrengthRsa,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AaAlgorithm {
    RsaRecovery,
    Ecdsa(DigestAlgorithm),
}
impl AaPolicy {
    pub(super) fn check(self, key: AaKeyParameters, algorithm: AaAlgorithm) -> Result<(), R> {
        match (key, algorithm) {
            (AaKeyParameters::Rsa { bits }, AaAlgorithm::RsaRecovery) => {
                let minimum = if self == Self::ModernOnly { 2048 } else { 1024 };
                // Byte-aligned RSA keys are this protocol's supported profile.
                if bits < minimum || bits > 8192 || bits % 8 != 0 {
                    return Err(R::Policy);
                }
            }
            (AaKeyParameters::Ec { bits, .. }, AaAlgorithm::Ecdsa(digest)) => {
                // ICAO 9303-11 6.1.2.3 requires SHA-224/256/384/512 with
                // digest output no larger than the selected EC key.
                let digest_bits = digest.output_bytes().checked_mul(8).ok_or(R::Arithmetic)?;
                if digest == DigestAlgorithm::Sha1
                    || !(224..=521).contains(&bits)
                    || digest_bits > usize::try_from(bits).map_err(|_| R::Arithmetic)?
                {
                    return Err(R::Policy);
                }
            }
            _ => return Err(R::Algorithm),
        }
        Ok(())
    }
    pub(super) fn check_rsa_hash(self, digest: DigestAlgorithm) -> Result<(), R> {
        if digest == DigestAlgorithm::Sha1 && self != Self::AllowReducedStrengthRsa {
            return Err(R::Policy);
        }
        Ok(())
    }
}
