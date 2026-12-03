// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{CaAgreement, CaCommandMode, CaErrorReason as R, CaPolicy, CaSuite};
use crate::{
    parsing::{asn1::DerValue, ber_tlv::parse_tlv_exact},
    security::infos::{Agreement, SecurityInfosView, SecurityProtocol, SymmetricSuite},
    sod::signed_data::AuthenticatedContent,
};
use rmrtd_crypto::{
    prime_groups::GroupElement,
    primitives::{DigestAlgorithm, SecretBytes, align_unsigned, digest_parts},
    random::SecureRandom,
};
use zeroize::Zeroize;
const CA_PROTOCOL_BRANCH: [u8; 8] = [4, 0, 127, 0, 7, 2, 2, 3];
/// Explicit algorithm/key choice. Inference is disabled unless separately enabled
/// for the legacy profile and only when no CAInfo is present anywhere in DG14.
pub struct CaSelection {
    pub(super) oid: [u8; 10],
    pub(super) key_id: Option<u32>,
    pub(super) mode: CaCommandMode,
    pub(super) policy: CaPolicy,
    pub(super) inference: bool,
}
impl CaSelection {
    pub fn new(
        oid: &[u8],
        key_id: Option<u32>,
        mode: CaCommandMode,
        policy: CaPolicy,
    ) -> Result<Self, R> {
        if !matches!(
            SecurityProtocol::from_oid(oid),
            SecurityProtocol::ChipAuthentication { .. }
        ) {
            return Err(R::Algorithm);
        }
        Ok(Self {
            oid: oid.try_into().map_err(|_| R::Algorithm)?,
            key_id,
            mode,
            policy,
            inference: false,
        })
    }
    pub fn allow_triple_des_key_inference(mut self) -> Result<Self, R> {
        if self.policy != CaPolicy::AllowReducedStrength
            || SecurityProtocol::from_oid(&self.oid).suite() != Some(SymmetricSuite::Tdes)
        {
            return Err(R::Policy);
        }
        self.inference = true;
        Ok(self)
    }
}
impl Drop for CaSelection {
    fn drop(&mut self) {
        self.key_id.zeroize();
    }
}
impl zeroize::ZeroizeOnDrop for CaSelection {}
/// Mathematically validated selected key. Parsing does not establish issuer trust.
pub struct CaKey {
    dg14: SecretBytes,
    pub(super) chip: GroupElement,
    pub(super) suite: CaSuite,
    pub(super) key_id: Option<u32>,
    inferred: bool,
}
impl CaKey {
    pub fn parse(raw: &[u8], selection: CaSelection) -> Result<Self, R> {
        let infos = infos(raw)?;
        let mut key = None;
        let mut found_info = false;
        let mut any_info = false;
        let mut keys = Vec::new();
        keys.try_reserve_exact(infos.entries().len())
            .map_err(|_| R::Allocation)?;
        for entry in infos.entries() {
            // An advertised future CA mechanism must block implicit legacy
            // selection even when this implementation cannot decode its suite.
            if entry.oid_value().starts_with(&CA_PROTOCOL_BRANCH) {
                any_info = true;
            }

            if matches!(entry.protocol(), SecurityProtocol::ChipAuthenticationKey(_)) {
                keys.push(entry);
            }
        }
        // ICAO 9303-11 9.2.6: identifiers are conditional when multiple keys
        // exist. Do not conflate absent and zero or choose an arbitrary first key.
        for (index, entry) in keys.iter().enumerate() {
            let id = entry.identifier().map_err(|_| R::Metadata)?;
            if keys.len() > 1 && id.is_none() {
                return Err(R::Ambiguous);
            }
            for earlier in keys.iter().take(index) {
                if earlier.identifier().map_err(|_| R::Metadata)? == id {
                    return Err(R::Ambiguous);
                }
            }
            if id == selection.key_id {
                if key.is_some() {
                    return Err(R::Ambiguous);
                }
                key = Some(*entry);
            }
        }
        for entry in infos.entries() {
            if matches!(
                entry.protocol(),
                SecurityProtocol::ChipAuthentication { .. }
            ) {
                any_info = true;
                if entry.oid_value() == selection.oid
                    && entry.identifier().map_err(|_| R::Metadata)? == selection.key_id
                {
                    if found_info {
                        return Err(R::Ambiguous);
                    }
                    if entry.version() != Some(1) {
                        return Err(R::Version);
                    }
                    found_info = true;
                }
            }
        }
        let inferred = !found_info && selection.inference && !any_info;
        if !found_info && !inferred {
            return Err(R::Metadata);
        }
        let key = key.ok_or(R::Metadata)?;
        // ICAO 9303-11 6.2.3.1/.2 and 8.5 constrain the received SPKI
        // algorithm as well as the mathematical domain. A protocol parameter
        // identifier alone cannot stand in for the required public-key format.
        rmrtd_crypto::primitives::PublicKeyInfoView::parse(key.required()).map_err(|_| R::Key)?;

        let domain = crate::security::infos::identify_shared_domain(
            &key.domain().map_err(|_| R::Domain)?.ok_or(R::Domain)?,
        )
        .map_err(|_| R::Domain)?;
        let suite = CaSuite::new(&selection.oid, domain, selection.mode, selection.policy)?;
        if key.protocol() != SecurityProtocol::ChipAuthenticationKey(suite.agreement()) {
            return Err(R::Metadata);
        }
        let raw_key = key.public_key_bits().map_err(|_| R::Key)?.ok_or(R::Key)?;
        let chip = if suite.agreement() == Agreement::Dh {
            let integer = DerValue::parse(raw_key).map_err(|_| R::Key)?;
            let number = integer.integer().map_err(|_| R::Key)?;
            let bytes = number.contents();
            if bytes.first().is_none_or(|b| b & 128 != 0) {
                return Err(R::Key);
            }
            let value = rmrtd_crypto::primitives::trim_leading_zeroes(bytes);
            let padded = align_unsigned(value, suite.group()?.field_len())?;
            suite.group()?.element(&padded)?
        } else {
            suite.group()?.element(raw_key)?
        };
        Ok(Self {
            dg14: SecretBytes::from_slice(raw)?,
            chip,
            suite,
            key_id: selection.key_id,
            inferred,
        })
    }
    pub fn suite(&self) -> CaSuite {
        self.suite
    }
    pub fn key_id(&self) -> Option<u32> {
        self.key_id
    }
    pub fn used_implicit_legacy(&self) -> bool {
        self.inferred
    }
    pub fn received_dg14(&self) -> &[u8] {
        self.dg14.expose_secret()
    }
    pub fn public_value(&self) -> &[u8] {
        self.chip.encoding()
    }
    pub fn start(&self, rng: &mut impl SecureRandom) -> Result<CaAgreement, R> {
        CaAgreement::start(self, rng)
    }
    /// ICAO 9303-11 6.2.1/.2: authenticate the issuer and exact received DG14
    /// hash before relying on the static agreement key or advertised algorithm.
    pub fn authenticate(self, issuer: &AuthenticatedContent) -> Result<AuthenticatedCaKey, R> {
        issuer
            .lds_security_object()
            .map_err(|_| R::Issuer)?
            .verify_data_groups(&[(14, self.received_dg14())])
            .map_err(|_| R::Issuer)?;
        let binding = digest_parts(
            DigestAlgorithm::Sha256,
            &[
                b"rmrtd CA document v1",
                issuer.content(),
                issuer.signer_certificate(),
                self.received_dg14(),
            ],
        )?;
        Ok(AuthenticatedCaKey {
            key: self,
            binding: SecretBytes::from_slice(&binding)?,
        })
    }
}
impl Drop for CaKey {
    fn drop(&mut self) {
        self.key_id.zeroize();
    }
}
impl zeroize::ZeroizeOnDrop for CaKey {}
/// Issuer-authenticated static key; no live-chip or freshness assertion yet.
/// ```compile_fail
/// use rmrtd_core::chip_authentication::CaKey;
/// fn bypass(key:CaKey,raw:&[u8]){let _=key.authenticate(raw);}
/// ```
pub struct AuthenticatedCaKey {
    pub(super) key: CaKey,
    binding: SecretBytes,
}
impl AuthenticatedCaKey {
    pub fn key(&self) -> &CaKey {
        &self.key
    }
    pub fn document_binding(&self) -> &[u8] {
        self.binding.expose_secret()
    }
}
impl zeroize::ZeroizeOnDrop for AuthenticatedCaKey {}
fn infos(raw: &[u8]) -> Result<SecurityInfosView<'_>, R> {
    if raw.len()
        > crate::security::infos::MAX_SECURITY_INFOS_BYTES
            .checked_add(8)
            .ok_or(R::Arithmetic)?
    {
        return Err(R::Size);
    }
    let root = parse_tlv_exact(raw).map_err(|_| R::Structure)?;
    if root.tag != 0x6e {
        return Err(R::Structure);
    }
    let view = SecurityInfosView::parse(root.value).map_err(|reason| match reason {
        crate::security::infos::SecurityInfoErrorReason::DuplicateIdentifier => R::Ambiguous,
        _ => R::Metadata,
    })?;
    // X.690 11.6: SecurityInfos is SET OF; received-byte retention does
    // not exempt its complete encodings from DER lexicographic ordering.
    if !view.is_canonical_der() {
        return Err(R::Metadata);
    }
    Ok(view)
}
