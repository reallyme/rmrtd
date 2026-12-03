// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{CvcKeyTemplate, TaAlgorithm, TaErrorReason as R, TaPolicy};
use crate::{
    parsing::encoding::encode_frame,
    security::infos::{StandardDomain, shared_curve_oid, shared_group},
};
use rmrtd_crypto::{
    active_authentication::{AaCryptoProvider, SoftwareAaCrypto},
    primitives::{
        PublicKeyInfoView, SecretBytes, SignatureVerifier, SoftwareSignatureVerifier,
        UnsignedIntegerView, VerificationPolicy, trim_leading_zeroes,
    },
};
use rmrtd_types::SensitiveBytes;
use zeroize::Zeroizing;
const MAX_ENCODING_OVERHEAD_BYTES: usize = 1024;

/// Explicit provider choice; portable operation does not introduce a host backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaCryptoProvider {
    Portable,
    #[cfg(feature = "host-crypto")]
    Host,
}
pub(super) struct ResolvedCvcKey {
    pub algorithm: TaAlgorithm,
    pub domain: Option<StandardDomain>,
    spki: SecretBytes,
    pub signature_bytes: usize,
}
impl CvcKeyTemplate<'_> {
    pub(super) fn resolve(
        &self,
        inherited: Option<StandardDomain>,
        policy: TaPolicy,
    ) -> Result<ResolvedCvcKey, R> {
        self.algorithm.check(policy)?;
        let (algorithm, key, domain, signature_bytes) = if self.algorithm.is_ec() {
            let domain = if self.has_domain_parameters() {
                let mut matched = None;
                for domain in StandardDomain::ALL {
                    // The TA profile admits registered prime curves up to 512 bits
                    // (ICAO 9303-11 7.1.4.2.2); P-521 is not a TA certificate domain.
                    if !(12..=17).contains(&domain.id()) {
                        continue;
                    }
                    let group = shared_group(domain).map_err(|_| R::Domain)?;
                    let (a, b) = group.curve_coefficients().ok_or(R::Domain)?;
                    if self.fields[1].value == group.modulus()
                        && self.fields[2].value == trim_leading_zeroes(a)
                        && self.fields[3].value == trim_leading_zeroes(b)
                        && self.fields[4].value == group.standard_generator_encoding()
                        && self.fields[5].value == group.order()
                        && self.fields.get(7).is_none_or(|f| f.value == [1])
                    {
                        matched = Some(domain);
                    }
                }
                matched.ok_or(R::Unsupported)?
            } else {
                inherited.ok_or(R::Domain)?
            };
            let group = shared_group(domain).map_err(|_| R::Domain)?;
            let point = self
                .fields
                .iter()
                .find(|f| f.tag == 0x86)
                .ok_or(R::PublicKey)?
                .value;
            group.element(point).map_err(|_| R::PublicKey)?;
            let ec_oid = frame(&[6], &[42, 134, 72, 206, 61, 2, 1])?;
            let curve_oid = frame(&[6], shared_curve_oid(domain.id()).ok_or(R::Domain)?)?;
            let algorithm = frame(&[48], &concat(&[&ec_oid, &curve_oid])?)?;
            let signature_bytes = group.modulus().len().checked_mul(2).ok_or(R::Arithmetic)?;
            (
                algorithm,
                concat(&[&[0], point])?,
                Some(domain),
                signature_bytes,
            )
        } else {
            let n = self.fields[1].value;
            let e = self.fields[2].value;
            let bits = UnsignedIntegerView::from_octets(n)?.bit_length()?;
            let permitted = if policy != TaPolicy::AllowReducedStrength {
                [2048, 3072].contains(&bits)
            } else {
                [1024, 1280, 1536, 2048, 3072].contains(&bits)
            };
            if !permitted {
                return Err(R::Policy);
            }
            let n = positive_integer(n)?;
            let e = positive_integer(e)?;
            let key = frame(&[48], &concat(&[&n, &e])?)?;
            (
                frame(&[48], &[6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 1, 5, 0])?,
                concat(&[&[0], &key])?,
                None,
                bits.checked_div(8).ok_or(R::Arithmetic)?,
            )
        };
        if let rmrtd_crypto::primitives::SignatureScheme::RsaPss { hash, .. } =
            self.algorithm.scheme()?
        {
            // RFC 8017 9.1.1 requires emLen >= hLen+sLen+2; the TA
            // profile fixes the salt length to the selected digest length.
            let minimum = hash
                .output_bytes()
                .checked_mul(2)
                .and_then(|n| n.checked_add(2))
                .ok_or(R::Arithmetic)?;
            if signature_bytes < minimum {
                return Err(R::Policy);
            }
        }
        let bits = frame(&[3], &key)?;
        let raw = frame(&[48], &concat(&[&algorithm, &bits])?)?;
        // The shared reader also enforces odd nonzero RSA modulus/exponent and
        // canonical SPKI framing before a provider can consume the key.
        PublicKeyInfoView::parse(&raw).map_err(|_| R::PublicKey)?;
        Ok(ResolvedCvcKey {
            algorithm: self.algorithm,
            domain,
            spki: SecretBytes::from_slice(&raw)?,
            signature_bytes,
        })
    }
}
impl ResolvedCvcKey {
    pub fn check_provider(&self, provider: TaCryptoProvider) -> Result<(), R> {
        if provider == TaCryptoProvider::Portable
            && self.algorithm.is_ec()
            && !matches!(
                self.algorithm.digest(),
                rmrtd_crypto::primitives::DigestAlgorithm::Sha256
                    | rmrtd_crypto::primitives::DigestAlgorithm::Sha384
                    | rmrtd_crypto::primitives::DigestAlgorithm::Sha512
            )
        {
            return Err(R::Unsupported);
        }
        Ok(())
    }
    pub fn verify(
        &self,
        provider: TaCryptoProvider,
        message: &[u8],
        signature: &[u8],
        policy: TaPolicy,
    ) -> Result<(), R> {
        self.check_provider(provider)?;
        self.algorithm.check(policy)?;
        if signature.len() != self.signature_bytes {
            return Err(R::Length);
        }
        let key = PublicKeyInfoView::parse(self.spki.expose_secret())?;
        if self.algorithm.is_ec() {
            let result = match provider {
                TaCryptoProvider::Portable => {
                    SoftwareAaCrypto.verify_ec(&key, self.algorithm.digest(), message, signature)
                }
                #[cfg(feature = "host-crypto")]
                TaCryptoProvider::Host => host_ec(&key, self.algorithm, message, signature, policy),
            };
            return result.map_err(|reason| match reason {
                rmrtd_crypto::primitives::PrimitiveErrorReason::Unsupported => R::Unsupported,
                _ => R::Signature,
            });
        }
        SoftwareSignatureVerifier
            .verify(
                &key,
                self.algorithm.scheme()?,
                message,
                signature,
                VerificationPolicy {
                    allow_sha1: policy == TaPolicy::AllowReducedStrength,
                    allow_pss_variants: false,
                    minimum_rsa_bits: if policy != TaPolicy::AllowReducedStrength {
                        2048
                    } else {
                        1024
                    },
                    minimum_ec_bits: 256,
                },
            )
            .map_err(|_| R::Signature)
    }
}
impl zeroize::ZeroizeOnDrop for ResolvedCvcKey {}
#[cfg(feature = "host-crypto")]
fn host_ec(
    key: &PublicKeyInfoView<'_>,
    algorithm: TaAlgorithm,
    message: &[u8],
    signature: &[u8],
    policy: TaPolicy,
) -> Result<(), rmrtd_crypto::primitives::PrimitiveErrorReason> {
    use rmrtd_crypto::{
        active_authentication::{AaKeyParameters, HostAaCrypto},
        primitives::{HostSignatureVerifier, PrimitiveErrorReason, signature_fixed_to_der},
    };
    let AaKeyParameters::Ec { group, .. } = HostAaCrypto.inspect_key(key)? else {
        return Err(PrimitiveErrorReason::PublicKey);
    };
    let der = signature_fixed_to_der(group, signature)?;
    // BSI TR-03110-3 A.7.4.1 includes EC SHA-1 only in the explicit
    // historical profile; TA policy is applied at this protocol boundary.
    HostSignatureVerifier.verify(
        key,
        algorithm
            .scheme()
            .map_err(|_| PrimitiveErrorReason::Unsupported)?,
        message,
        &der,
        VerificationPolicy {
            allow_sha1: policy == TaPolicy::AllowReducedStrength,
            allow_pss_variants: false,
            minimum_rsa_bits: 2048,
            minimum_ec_bits: 256,
        },
    )
}
pub(super) fn concat(parts: &[&[u8]]) -> Result<SensitiveBytes, R> {
    let length = parts
        .iter()
        .try_fold(0usize, |n, p| n.checked_add(p.len()).ok_or(R::Arithmetic))?;
    if length
        > super::MAX_CVC_BYTES
            .checked_add(MAX_ENCODING_OVERHEAD_BYTES)
            .ok_or(R::Arithmetic)?
    {
        return Err(R::Size);
    }
    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve_exact(length).map_err(|_| R::Allocation)?;
    for part in parts {
        out.extend_from_slice(part);
    }
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *out)))
}
pub(super) fn frame(tag: &[u8], value: &[u8]) -> Result<SensitiveBytes, R> {
    encode_frame(tag, value).map_err(|_| R::Structure)
}
fn positive_integer(raw: &[u8]) -> Result<SensitiveBytes, R> {
    // CVC unsigned integers become positive ASN.1 INTEGERs only for the shared
    // RSA provider's PKCS#1/SPKI schema (RFC 8017 Appendix A.1.1).
    let sign = if raw.first().is_some_and(|b| b & 128 != 0) {
        &[0][..]
    } else {
        &[][..]
    };
    frame(&[2], &concat(&[sign, raw])?)
}
