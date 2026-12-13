// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{AaAlgorithm, AaErrorReason as R, AaPolicy};
use crate::parsing::{asn1::DerValue, ber_tlv::parse_tlv_exact};
use crate::security::infos::{SecurityInfosView, SecurityProtocol};
use crate::sod::signed_data::AuthenticatedContent;
use rmrtd_crypto::active_authentication::{AaCryptoProvider, AaKeyParameters};
use rmrtd_crypto::primitives::{
    DigestAlgorithm, PublicKeyAlgorithm, PublicKeyInfoView, SecretBytes, digest_parts,
};
const MAX_DG15_BYTES: usize = 4104;

/// Parsed and mathematically checked key/profile; issuer trust is still absent.
pub struct AaKey {
    pub(super) dg15: SecretBytes,
    dg14: Option<SecretBytes>,
    pub(super) parameters: AaKeyParameters,
    pub(super) algorithm: AaAlgorithm,
    pub(super) policy: AaPolicy,
}
impl AaKey {
    pub fn parse(
        dg15: &[u8],
        dg14: Option<&[u8]>,
        policy: AaPolicy,
        provider: &impl AaCryptoProvider,
    ) -> Result<Self, R> {
        if dg15.len() > MAX_DG15_BYTES {
            return Err(R::Size);
        }
        let key = dg15_spki(dg15)?;
        if !matches!(
            key.algorithm(),
            PublicKeyAlgorithm::Rsa | PublicKeyAlgorithm::Ec
        ) {
            return Err(R::Algorithm);
        }
        let parameters = provider.inspect_key(&key)?;
        let algorithm = match parameters {
            AaKeyParameters::Rsa { .. } => AaAlgorithm::RsaRecovery,
            AaKeyParameters::Ec { .. } => {
                AaAlgorithm::Ecdsa(select_ec_digest(dg14.ok_or(R::Metadata)?)?)
            }
        };
        if let Some(raw) = dg14 {
            let infos = check_dg14(raw)?;
            if matches!(parameters, AaKeyParameters::Rsa { .. })
                && infos
                    .entries()
                    .iter()
                    .any(|entry| entry.protocol() == SecurityProtocol::ActiveAuthentication)
            {
                return Err(R::Metadata);
            }
        }
        policy.check(parameters, algorithm)?;
        Ok(Self {
            dg15: SecretBytes::from_slice(dg15)?,
            dg14: dg14.map(SecretBytes::from_slice).transpose()?,
            parameters,
            algorithm,
            policy,
        })
    }
    pub fn algorithm(&self) -> AaAlgorithm {
        self.algorithm
    }
    pub fn parameters(&self) -> AaKeyParameters {
        self.parameters
    }
    pub fn public_key(&self) -> Result<PublicKeyInfoView<'_>, R> {
        dg15_spki(self.dg15.expose_secret())
    }
    pub fn received_dg15(&self) -> &[u8] {
        self.dg15.expose_secret()
    }
    /// ICAO 9303-11 6.1.6: issuer authentication and the exact received DG
    /// hashes precede reliance on the AA public key and signature algorithm.
    pub fn authenticate(self, sod: &AuthenticatedContent) -> Result<AuthenticatedAaKey, R> {
        let lds = sod.lds_security_object().map_err(|_| R::Issuer)?;
        let dg15 = self.dg15.expose_secret();
        lds.verify_data_groups(&[(15, dg15)])
            .map_err(|_| R::Issuer)?;
        if let Some(dg14) = self.dg14.as_ref() {
            lds.verify_data_groups(&[(14, dg14.expose_secret())])
                .map_err(|_| R::Issuer)?;
        }
        let binding = digest_parts(
            DigestAlgorithm::Sha256,
            &[
                b"rmrtd AA document v1",
                sod.content(),
                sod.signer_certificate(),
                dg15,
                self.dg14
                    .as_ref()
                    .map_or(&[][..], SecretBytes::expose_secret),
            ],
        )?;
        Ok(AuthenticatedAaKey {
            key: self,
            binding: SecretBytes::from_slice(&binding)?,
        })
    }
}
impl zeroize::ZeroizeOnDrop for AaKey {}
/// Issuer-authenticated key/profile; this alone does not authenticate a chip.
///
/// ```compile_fail
/// use rmrtd_core::active_authentication::AaKey;
/// fn bypass(key: AaKey, raw: &[u8]) { let _ = key.authenticate(raw); }
/// ```
pub struct AuthenticatedAaKey {
    pub(super) key: AaKey,
    pub(super) binding: SecretBytes,
}
impl AuthenticatedAaKey {
    pub fn key(&self) -> &AaKey {
        &self.key
    }
    pub fn document_binding(&self) -> &[u8] {
        self.binding.expose_secret()
    }
}
impl zeroize::ZeroizeOnDrop for AuthenticatedAaKey {}
pub(super) fn dg15_spki(raw: &[u8]) -> Result<PublicKeyInfoView<'_>, R> {
    if raw.len() > MAX_DG15_BYTES {
        return Err(R::Size);
    }
    let root = parse_tlv_exact(raw).map_err(|_| R::Structure)?;
    if root.tag != 0x6f || root.value.is_empty() || root.value.len() > 4096 {
        return Err(R::Structure);
    }
    PublicKeyInfoView::parse(root.value).map_err(|_| R::Key)
}
fn check_dg14(raw: &[u8]) -> Result<SecurityInfosView<'_>, R> {
    if raw.len()
        > crate::security::infos::MAX_SECURITY_INFOS_BYTES
            .checked_add(8)
            .ok_or(R::Arithmetic)?
    {
        return Err(R::Size);
    }
    let root = parse_tlv_exact(raw).map_err(|_| R::Metadata)?;
    if root.tag != 0x6e {
        return Err(R::Metadata);
    }
    SecurityInfosView::parse(root.value).map_err(|_| R::Metadata)
}
fn select_ec_digest(raw: &[u8]) -> Result<DigestAlgorithm, R> {
    let infos = check_dg14(raw)?;
    let mut selected = None;
    for info in infos.entries() {
        if info.protocol() != SecurityProtocol::ActiveAuthentication {
            continue;
        }
        if selected.is_some() {
            return Err(R::Metadata);
        }
        let value =
            DerValue::parse(info.optional().ok_or(R::Metadata)?).map_err(|_| R::Metadata)?;
        if value.tag().number() != 6 {
            return Err(R::Metadata);
        }
        let oid = value.contents();
        let hash = match oid.last() {
            Some(2) => DigestAlgorithm::Sha224,
            Some(3) => DigestAlgorithm::Sha256,
            Some(4) => DigestAlgorithm::Sha384,
            Some(5) => DigestAlgorithm::Sha512,
            _ => return Err(R::Policy),
        };
        selected = Some(hash);
    }
    selected.ok_or(R::Metadata)
}
