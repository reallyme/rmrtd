// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{AaCryptoProvider, AaKeyParameters, RsaPublicRepresentatives};
use crate::primitives::{
    DigestAlgorithm, EcdsaSignatureView, GroupProvider, HostGroupProvider, HostSignatureVerifier,
    PrimitiveErrorReason as R, PublicKeyAlgorithm, PublicKeyInfoView, SignatureScheme,
    SignatureVerifier, ValidatedPublicKeyInfo, VerificationPolicy,
};
/// Explicit native provider for all registered prime EC domains and AA hashes.
pub struct HostAaCrypto;
impl AaCryptoProvider for HostAaCrypto {
    fn inspect_key(&self, key: &PublicKeyInfoView<'_>) -> Result<AaKeyParameters, R> {
        let validated = ValidatedPublicKeyInfo::parse(key.raw())?;
        match validated.algorithm() {
            PublicKeyAlgorithm::Rsa => Ok(AaKeyParameters::Rsa {
                bits: validated.bits(),
            }),
            PublicKeyAlgorithm::Ec => {
                if key.key_bits().first() != Some(&4) {
                    return Err(R::Point);
                }
                Ok(AaKeyParameters::Ec {
                    bits: validated.bits(),
                    group: validated.group().ok_or(R::Domain)?,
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
        let AaKeyParameters::Ec { group, .. } = self.inspect_key(key)? else {
            return Err(R::PublicKey);
        };
        let der = match crate::primitives::signature_fixed_to_der(group, signature) {
            Ok(value) => value,
            Err(R::Unsupported) => {
                let parameters = HostGroupProvider.parameters(group)?;
                EcdsaSignatureView::from_raw(signature, parameters.order())?.to_der()?
            }
            Err(reason) => return Err(reason),
        };
        HostSignatureVerifier.verify(
            key,
            SignatureScheme::Ecdsa(digest),
            challenge,
            &der,
            VerificationPolicy {
                allow_sha1: false,
                allow_pss_variants: false,
                minimum_rsa_bits: 1024,
                minimum_ec_bits: 224,
            },
        )
    }
}
