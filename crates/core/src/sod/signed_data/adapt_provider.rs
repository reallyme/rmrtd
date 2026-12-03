// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    CmsCryptoProvider, CmsDigest, CmsErrorReason as Reason, CmsPolicy, CmsSignature,
    ProviderCmsCrypto,
};
use rmrtd_crypto::primitives::HostSignatureVerifier;
/// Explicit native adapter. Portable callers select a provider through
/// ProviderCmsCrypto, without linking OpenSSL into the default shared build.
pub struct HostCmsCrypto;
impl CmsCryptoProvider for HostCmsCrypto {
    fn digest(&self, algorithm: CmsDigest, bytes: &[u8]) -> Result<crate::SensitiveBytes, Reason> {
        ProviderCmsCrypto::new(HostSignatureVerifier).digest(algorithm, bytes)
    }
    fn verify(
        &self,
        certificate: &[u8],
        algorithm: CmsSignature,
        message: &[u8],
        signature: &[u8],
        policy: CmsPolicy,
    ) -> Result<(), Reason> {
        ProviderCmsCrypto::new(HostSignatureVerifier).verify(
            certificate,
            algorithm,
            message,
            signature,
            policy,
        )
    }
}
