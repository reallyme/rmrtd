// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{CmsContentType, CmsDigest, CmsErrorReason as Reason, CmsSignature, SignedDataView};
use crate::memory::SensitiveBytes;
#[derive(Debug, Clone, Copy)]
pub struct CmsPolicy {
    pub allow_sha1: bool,
    pub allow_small_ec_groupdsa_null: bool,
    pub allow_legacy_content: bool,
    pub allow_pss_variants: bool,
    pub minimum_rsa_bits: u32,
    pub minimum_ec_bits: u32,
}
impl Default for CmsPolicy {
    fn default() -> Self {
        Self {
            allow_sha1: false,
            allow_small_ec_groupdsa_null: false,
            allow_legacy_content: false,
            allow_pss_variants: false,
            minimum_rsa_bits: 2048,
            minimum_ec_bits: 224,
        }
    }
}
impl CmsPolicy {
    pub fn allow_older_sod_profiles() -> Self {
        Self {
            allow_sha1: true,
            allow_small_ec_groupdsa_null: true,
            allow_legacy_content: true,
            allow_pss_variants: true,
            ..Self::default()
        }
    }
    fn check(self, view: &SignedDataView<'_>) -> Result<(), Reason> {
        if !self.allow_sha1 && view.digest() == CmsDigest::Sha1 {
            return Err(Reason::AlgorithmPolicy);
        }
        if !self.allow_small_ec_groupdsa_null
            && view.signature_algorithm() == CmsSignature::Ecdsa(CmsDigest::Sha1)
        {
            let algorithm = crate::parsing::asn1::DerValue::parse(view.signature_algorithm_der())
                .map_err(|_| Reason::Der)?;
            if super::fields::algorithm(algorithm)?.1.is_some() {
                return Err(Reason::AlgorithmPolicy);
            }
        }
        if !self.allow_legacy_content
            && matches!(
                view.content_type(),
                CmsContentType::LegacySod | CmsContentType::LegacySdu
            )
        {
            return Err(Reason::ContentType);
        }
        self.check_signature(view.signature_algorithm())
    }
    pub(super) fn check_signature(self, algorithm: CmsSignature) -> Result<(), Reason> {
        if !self.allow_sha1 && algorithm.digest() == CmsDigest::Sha1 {
            return Err(Reason::AlgorithmPolicy);
        }
        if let CmsSignature::RsaPss(params) = algorithm
            && !self.allow_pss_variants
            && (params.hash != params.mgf_hash
                || usize::try_from(params.salt_length).map_err(|_| Reason::PssParameters)?
                    != params.hash.length())
        {
            return Err(Reason::AlgorithmPolicy);
        }
        Ok(())
    }
}
pub trait CmsCryptoProvider {
    fn digest(&self, algorithm: CmsDigest, bytes: &[u8]) -> Result<SensitiveBytes, Reason>;
    fn verify(
        &self,
        certificate: &[u8],
        algorithm: CmsSignature,
        signed_bytes: &[u8],
        signature: &[u8],
        policy: CmsPolicy,
    ) -> Result<(), Reason>;
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmsRevocationStatus {
    Good,
    Revoked,
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmsRevocationPolicy {
    RequireGood,
    AllowUnknown,
}
/// Trusted resolver: status must bind both certificates and the supplied time.
pub trait CmsRevocationProvider {
    fn check(
        &self,
        certificate: &[u8],
        issuer: &[u8],
        at_unix_seconds: i64,
    ) -> Result<CmsRevocationStatus, Reason>;
}
pub struct RevocationUnavailable;
impl CmsRevocationProvider for RevocationUnavailable {
    fn check(
        &self,
        _certificate: &[u8],
        _issuer: &[u8],
        _at: i64,
    ) -> Result<CmsRevocationStatus, Reason> {
        Ok(CmsRevocationStatus::Unknown)
    }
}
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct CmsTrustEvidence {
    pub(crate) anchor_sha256: [u8; 32],
    #[zeroize(skip)]
    pub(crate) revocation: CmsRevocationStatus,
}
impl CmsTrustEvidence {
    pub fn new(anchor_sha256: [u8; 32], revocation: CmsRevocationStatus) -> Self {
        Self {
            anchor_sha256,
            revocation,
        }
    }
    pub fn anchor_sha256(&self) -> &[u8; 32] {
        &self.anchor_sha256
    }
    pub fn revocation(&self) -> CmsRevocationStatus {
        self.revocation
    }
}
pub trait CmsTrustProvider {
    fn validate_chain(
        &self,
        certificate: &[u8],
        embedded_certificates: &[&[u8]],
        at_unix_seconds: i64,
    ) -> Result<CmsTrustEvidence, Reason>;
}
pub struct SignatureVerifiedContent {
    content: SensitiveBytes,
    certificate: SensitiveBytes,
    kind: CmsContentType,
}
pub struct AuthenticatedContent {
    verified: SignatureVerifiedContent,
    trust: CmsTrustEvidence,
}
impl SignedDataView<'_> {
    pub fn verify_signature(
        &self,
        provider: &impl CmsCryptoProvider,
        policy: CmsPolicy,
    ) -> Result<SignatureVerifiedContent, Reason> {
        policy.check(self)?;
        let digest = provider.digest(self.digest(), self.content())?;
        if digest.len() != self.digest().length()
            || !rmrtd_crypto::ct_eq(&digest, self.message_digest())
        {
            return Err(Reason::MessageDigest);
        }
        let signed = self.signed_attributes_der()?;
        provider.verify(
            self.signer_certificate(),
            self.signature_algorithm(),
            &signed,
            self.signature(),
            policy,
        )?;
        Ok(SignatureVerifiedContent {
            content: super::owned::copy(self.content())?,
            certificate: super::owned::copy(self.signer_certificate())?,
            kind: self.content_type(),
        })
    }
    pub fn authenticate(
        &self,
        crypto: &impl CmsCryptoProvider,
        trust: &impl CmsTrustProvider,
        policy: CmsPolicy,
        revocation_policy: CmsRevocationPolicy,
        at_unix_seconds: i64,
    ) -> Result<AuthenticatedContent, Reason> {
        let verified = self.verify_signature(crypto, policy)?;
        let evidence = trust.validate_chain(
            self.signer_certificate(),
            self.certificates(),
            at_unix_seconds,
        )?;
        match evidence.revocation {
            CmsRevocationStatus::Revoked => return Err(Reason::Revoked),
            CmsRevocationStatus::Unknown
                if revocation_policy == CmsRevocationPolicy::RequireGood =>
            {
                return Err(Reason::RevocationUnknown);
            }
            _ => {}
        }
        Ok(AuthenticatedContent {
            verified,
            trust: evidence,
        })
    }
}
impl SignatureVerifiedContent {
    pub fn content(&self) -> &[u8] {
        &self.content
    }
    pub fn signer_certificate(&self) -> &[u8] {
        &self.certificate
    }
    pub fn content_type(&self) -> CmsContentType {
        self.kind
    }
}
impl AuthenticatedContent {
    pub fn lds_security_object(
        &self,
    ) -> Result<crate::sod::lds::LdsSecurityObjectView<'_>, Reason> {
        if self.verified.kind == CmsContentType::CardSecurity {
            return Err(Reason::ContentType);
        }
        crate::sod::lds::LdsSecurityObjectView::parse(self.content())
    }
    pub fn content(&self) -> &[u8] {
        self.verified.content()
    }
    pub fn signer_certificate(&self) -> &[u8] {
        self.verified.signer_certificate()
    }
    pub fn trust(&self) -> &CmsTrustEvidence {
        &self.trust
    }
    pub fn security_infos(&self) -> Result<crate::security::infos::SecurityInfosView<'_>, Reason> {
        if self.verified.kind != CmsContentType::CardSecurity {
            return Err(Reason::ContentType);
        }
        crate::security::infos::SecurityInfosView::parse(self.content())
            .map_err(|_| Reason::Structure)
    }
}
impl zeroize::ZeroizeOnDrop for SignatureVerifiedContent {}
impl zeroize::ZeroizeOnDrop for AuthenticatedContent {}
impl std::fmt::Debug for SignatureVerifiedContent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SignatureVerifiedContent([REDACTED])")
    }
}
impl std::fmt::Debug for AuthenticatedContent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthenticatedContent([REDACTED])")
    }
}
impl std::fmt::Debug for CmsTrustEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CmsTrustEvidence([REDACTED])")
    }
}
