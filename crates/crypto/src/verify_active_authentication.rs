// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Explicit public-key providers for passport Active Authentication.
#[cfg(feature = "host-crypto")]
#[path = "active_authentication/verify_host.rs"]
mod host;
#[path = "active_authentication/verify_software.rs"]
mod software;
use crate::primitives::{DigestAlgorithm, GroupId, PrimitiveErrorReason, PublicKeyInfoView};
pub use crypto_rsa::RsaPublicRepresentatives;
#[cfg(feature = "host-crypto")]
pub use host::HostAaCrypto;
pub use software::SoftwareAaCrypto;

/// Public algorithm vocabulary, not issuer authentication or key ownership.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AaKeyParameters {
    Rsa { bits: u32 },
    Ec { bits: u32, group: GroupId },
}
impl AaKeyParameters {
    pub fn signature_bytes(self) -> Result<usize, PrimitiveErrorReason> {
        let (bits, factor) = match self {
            Self::Rsa { bits } => (bits, 1_usize),
            Self::Ec { bits, .. } => (bits, 2),
        };
        usize::try_from(bits)
            .ok()
            .and_then(|value| value.checked_add(7))
            .and_then(|value| value.checked_div(8))
            .and_then(|value| value.checked_mul(factor))
            .ok_or(PrimitiveErrorReason::Arithmetic)
    }
    pub fn bits(self) -> u32 {
        match self {
            Self::Rsa { bits } | Self::Ec { bits, .. } => bits,
        }
    }
}
/// Implementations validate mathematical keys and report unsupported suites;
/// protocol policy, issuer authentication and challenge freshness remain separate.
pub trait AaCryptoProvider {
    fn inspect_key(
        &self,
        key: &PublicKeyInfoView<'_>,
    ) -> Result<AaKeyParameters, PrimitiveErrorReason>;
    fn rsa_representatives(
        &self,
        key: &PublicKeyInfoView<'_>,
        signature: &[u8],
    ) -> Result<RsaPublicRepresentatives, PrimitiveErrorReason>;
    fn verify_ec(
        &self,
        key: &PublicKeyInfoView<'_>,
        digest: DigestAlgorithm,
        challenge: &[u8],
        signature: &[u8],
    ) -> Result<(), PrimitiveErrorReason>;
}
fn rsa(
    key: &PublicKeyInfoView<'_>,
    signature: &[u8],
) -> Result<RsaPublicRepresentatives, PrimitiveErrorReason> {
    use crate::random::CryptoError;
    use PrimitiveErrorReason as R;
    use crypto_rsa::RsaPublicKeyDerEncoding;
    crypto_rsa::rsa_public_representatives(key.raw(), RsaPublicKeyDerEncoding::Spki, signature)
        .map_err(|error| match error {
            CryptoError::PRIMITIVE_INVALID_PUBLIC_KEY => R::PublicKey,
            CryptoError::PRIMITIVE_INVALID_LENGTH => R::Length,
            CryptoError::PRIMITIVE_INVALID_SIGNATURE => R::SignatureEncoding,
            _ => R::Provider,
        })
}
