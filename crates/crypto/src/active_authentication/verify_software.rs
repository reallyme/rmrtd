// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{AaCryptoProvider, AaKeyParameters, RsaPublicRepresentatives};
use crate::primitives::{
    DigestAlgorithm, PrimitiveErrorReason as R, PublicKeyAlgorithm, PublicKeyInfoView,
    software_ec::SoftwareEcKey,
};
/// Portable shared RSA and seven-curve ECDSA provider. SHA-224 and smaller legacy
/// EC domains require an explicitly selected provider with those capabilities.
pub struct SoftwareAaCrypto;
impl AaCryptoProvider for SoftwareAaCrypto {
    fn inspect_key(&self, key: &PublicKeyInfoView<'_>) -> Result<AaKeyParameters, R> {
        match key.algorithm() {
            PublicKeyAlgorithm::Rsa => {
                let (n, _) = key.rsa_components()?;
                let bits = u32::try_from(n.bit_length()?).map_err(|_| R::Arithmetic)?;
                if !(1024..=8192).contains(&bits) {
                    return Err(R::PublicKey);
                }
                Ok(AaKeyParameters::Rsa { bits })
            }
            PublicKeyAlgorithm::Ec => {
                let selected = SoftwareEcKey::parse(key)?;
                Ok(AaKeyParameters::Ec {
                    bits: selected.bits()?,
                    group: selected.group_id(),
                })
            }
            _ => Err(R::PublicKey),
        }
    }
    fn rsa_representatives(
        &self,
        key: &PublicKeyInfoView<'_>,
        signature: &[u8],
    ) -> Result<RsaPublicRepresentatives, R> {
        super::rsa(key, signature)
    }
    fn verify_ec(
        &self,
        key: &PublicKeyInfoView<'_>,
        digest: DigestAlgorithm,
        challenge: &[u8],
        signature: &[u8],
    ) -> Result<(), R> {
        SoftwareEcKey::parse(key)?.verify_fixed(key, digest, challenge, signature)
    }
}
