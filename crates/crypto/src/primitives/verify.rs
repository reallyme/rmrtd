// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    DigestAlgorithm, PrimitiveErrorReason as Reason, PublicKeyAlgorithm, PublicKeyInfoView,
};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureScheme {
    RsaPkcs1(DigestAlgorithm),
    Ecdsa(DigestAlgorithm),
    RsaPss {
        hash: DigestAlgorithm,
        mgf_hash: DigestAlgorithm,
        salt_length: u32,
    },
}
impl SignatureScheme {
    pub fn digest(self) -> DigestAlgorithm {
        match self {
            Self::RsaPkcs1(d) | Self::Ecdsa(d) => d,
            Self::RsaPss { hash, .. } => hash,
        }
    }
}
#[derive(Debug, Clone, Copy)]
pub struct VerificationPolicy {
    pub allow_sha1: bool,
    pub allow_pss_variants: bool,
    pub minimum_rsa_bits: u32,
    pub minimum_ec_bits: u32,
}
impl Default for VerificationPolicy {
    fn default() -> Self {
        Self {
            allow_sha1: false,
            allow_pss_variants: false,
            minimum_rsa_bits: 2048,
            minimum_ec_bits: 224,
        }
    }
}
impl VerificationPolicy {
    pub fn check(
        self,
        key: &PublicKeyInfoView<'_>,
        scheme: SignatureScheme,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Reason> {
        if message.len() > super::MAX_PRIMITIVE_BYTES || signature.len() > super::MAX_INTEGER_BYTES
        {
            return Err(Reason::Size);
        }
        if signature.is_empty() {
            return Err(Reason::Length);
        }
        if !self.allow_sha1 && scheme.digest() == DigestAlgorithm::Sha1 {
            return Err(Reason::Policy);
        }
        match scheme {
            SignatureScheme::RsaPkcs1(_) | SignatureScheme::RsaPss { .. } => {
                if key.algorithm() == PublicKeyAlgorithm::RsaPss
                    && matches!(scheme, SignatureScheme::RsaPkcs1(_))
                {
                    return Err(Reason::PublicKey);
                }
                let (modulus, _) = key.rsa_components()?;
                let bits = modulus.bit_length()?;
                if bits < usize::try_from(self.minimum_rsa_bits).map_err(|_| Reason::Policy)?
                    || bits > 8192
                {
                    return Err(Reason::Policy);
                }
                let width = bits.checked_add(7).ok_or(Reason::Arithmetic)? / 8;
                if signature.len() != width {
                    return Err(Reason::Length);
                }
            }
            SignatureScheme::Ecdsa(_) => {
                if key.algorithm() != PublicKeyAlgorithm::Ec {
                    return Err(Reason::PublicKey);
                }
            }
        }
        if let SignatureScheme::RsaPss {
            hash,
            mgf_hash,
            salt_length,
        } = scheme
        {
            if salt_length > 1024 {
                return Err(Reason::Size);
            }
            if !self.allow_pss_variants
                && (hash != mgf_hash
                    || usize::try_from(salt_length).map_err(|_| Reason::Arithmetic)?
                        != hash.output_bytes())
            {
                return Err(Reason::Policy);
            }
        }
        Ok(())
    }
}
/// Verifies exact unhashed message bytes with the explicitly selected scheme.
/// Successful verification does not establish issuer trust or protocol freshness.
pub trait SignatureVerifier {
    fn verify(
        &self,
        key: &PublicKeyInfoView<'_>,
        scheme: SignatureScheme,
        message: &[u8],
        signature: &[u8],
        policy: VerificationPolicy,
    ) -> Result<(), Reason>;
}
/// Portable shared RSA and seven-curve EC verification. RSA supports
/// SHA-1/256/384/512; EC supports SHA-256/384/512 on validated named or exact
/// standard explicit domains. Other suites fail with a typed capability reason.
pub struct SoftwareSignatureVerifier;
impl SignatureVerifier for SoftwareSignatureVerifier {
    fn verify(
        &self,
        key: &PublicKeyInfoView<'_>,
        scheme: SignatureScheme,
        message: &[u8],
        signature: &[u8],
        policy: VerificationPolicy,
    ) -> Result<(), Reason> {
        policy.check(key, scheme, message, signature)?;
        fn hash(digest: DigestAlgorithm) -> Result<crypto_rsa::RsaHash, Reason> {
            match digest {
                DigestAlgorithm::Sha1 => Ok(crypto_rsa::RsaHash::Sha1),
                DigestAlgorithm::Sha256 => Ok(crypto_rsa::RsaHash::Sha256),
                DigestAlgorithm::Sha384 => Ok(crypto_rsa::RsaHash::Sha384),
                DigestAlgorithm::Sha512 => Ok(crypto_rsa::RsaHash::Sha512),
                DigestAlgorithm::Sha224 => Err(Reason::Unsupported),
            }
        }
        if key.algorithm() == PublicKeyAlgorithm::RsaPss {
            return Err(Reason::Unsupported);
        }
        match scheme {
            SignatureScheme::RsaPkcs1(digest) => crypto_rsa::verify_rsa_pkcs1v15(
                key.raw(),
                crypto_rsa::RsaPublicKeyDerEncoding::Spki,
                hash(digest)?,
                message,
                signature,
            )
            .map_err(|_| Reason::Verification),
            SignatureScheme::RsaPss {
                hash: message_hash,
                mgf_hash,
                salt_length,
            } => crypto_rsa::verify_rsa_pss(
                key.raw(),
                crypto_rsa::RsaPublicKeyDerEncoding::Spki,
                crypto_rsa::RsaPssParams {
                    message_hash: hash(message_hash)?,
                    mgf1_hash: hash(mgf_hash)?,
                    salt_len: usize::try_from(salt_length).map_err(|_| Reason::Arithmetic)?,
                },
                message,
                signature,
            )
            .map_err(|_| Reason::Verification),
            SignatureScheme::Ecdsa(digest) => {
                let selected = super::software_ec::SoftwareEcKey::parse(key)?;
                if selected.bits()? < policy.minimum_ec_bits {
                    return Err(Reason::Policy);
                }
                // X.690 canonical signature syntax and group-order policy are
                // enforced by the shared converter before mathematical verification.
                let fixed = super::signature_der_to_fixed(selected.group_id(), signature)?;
                selected.verify_fixed(key, digest, message, &fixed)
            }
        }
    }
}
