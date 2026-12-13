// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{CmsCryptoProvider, CmsDigest, CmsErrorReason as Reason, CmsPolicy, CmsSignature};
use rmrtd_crypto::primitives::{
    DigestAlgorithm, PrimitiveErrorReason, PublicKeyInfoView, SignatureScheme, SignatureVerifier,
    VerificationPolicy,
};
/// Adapt a verifier-owned signature backend to the passport CMS boundary.
/// Certificate path/revocation policy remains an independent capability.
pub struct ProviderCmsCrypto<P> {
    provider: P,
}
impl<P> ProviderCmsCrypto<P> {
    pub fn new(provider: P) -> Self {
        Self { provider }
    }
}
impl From<CmsDigest> for DigestAlgorithm {
    fn from(value: CmsDigest) -> Self {
        match value {
            CmsDigest::Sha1 => Self::Sha1,
            CmsDigest::Sha224 => Self::Sha224,
            CmsDigest::Sha256 => Self::Sha256,
            CmsDigest::Sha384 => Self::Sha384,
            CmsDigest::Sha512 => Self::Sha512,
        }
    }
}
impl From<CmsSignature> for SignatureScheme {
    fn from(value: CmsSignature) -> Self {
        match value {
            CmsSignature::RsaPkcs1(d) => Self::RsaPkcs1(d.into()),
            CmsSignature::Ecdsa(d) => Self::Ecdsa(d.into()),
            CmsSignature::RsaPss(p) => Self::RsaPss {
                hash: p.hash.into(),
                mgf_hash: p.mgf_hash.into(),
                salt_length: p.salt_length,
            },
        }
    }
}
fn reason(error: PrimitiveErrorReason) -> Reason {
    match error {
        PrimitiveErrorReason::Policy => Reason::AlgorithmPolicy,
        PrimitiveErrorReason::Size => Reason::Size,
        PrimitiveErrorReason::PublicKey => Reason::KeyAlgorithm,
        PrimitiveErrorReason::Unsupported => Reason::SignatureAlgorithm,
        PrimitiveErrorReason::Allocation => Reason::Allocation,
        _ => Reason::Signature,
    }
}
impl<P: SignatureVerifier> CmsCryptoProvider for ProviderCmsCrypto<P> {
    fn digest(&self, algorithm: CmsDigest, raw: &[u8]) -> Result<crate::SensitiveBytes, Reason> {
        rmrtd_crypto::primitives::digest_parts(algorithm.into(), &[raw]).map_err(reason)
    }
    fn verify(
        &self,
        certificate: &[u8],
        algorithm: CmsSignature,
        message: &[u8],
        signature: &[u8],
        policy: CmsPolicy,
    ) -> Result<(), Reason> {
        if certificate.len() > super::MAX_CMS_CERTIFICATE_BYTES
            || message.len() > super::MAX_CMS_BYTES
            || signature.len() > super::MAX_CMS_SIGNATURE_BYTES
        {
            return Err(Reason::Size);
        }
        policy.check_signature(algorithm)?;
        let (tail, certificate) = x509_parser::prelude::parse_x509_certificate(certificate)
            .map_err(|_| Reason::Certificate)?;
        if !tail.is_empty() {
            return Err(Reason::Certificate);
        }
        let key = PublicKeyInfoView::parse(certificate.public_key().raw).map_err(reason)?;
        self.provider
            .verify(
                &key,
                algorithm.into(),
                message,
                signature,
                VerificationPolicy {
                    allow_sha1: policy.allow_sha1,
                    allow_pss_variants: policy.allow_pss_variants,
                    minimum_rsa_bits: policy.minimum_rsa_bits,
                    minimum_ec_bits: policy.minimum_ec_bits,
                },
            )
            .map_err(reason)
    }
}
