// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{PaceErrorReason as Reason, PaceSuite};
use crate::{
    security::infos::{Agreement, DomainParametersView, SecurityProtocol},
    sod::signed_data::AuthenticatedContent,
};
use rmrtd_crypto::{
    prime_groups::{GroupElement, GroupScalar},
    primitives::{
        BlockMode, CipherDirection, DerivedKey, DigestAlgorithm, PaddingBlock, SecretBytes,
        cipher_no_padding, digest_parts, unpad_method2,
    },
};

/// Pending CAM equation and exact PACE transcript binding. It grants no chip
/// authenticity until `verify` consumes authenticated CardSecurity evidence.
///
/// ```compile_fail
/// use rmrtd_core::pace::PaceCamEvidence;
/// fn bypass(pending: PaceCamEvidence, raw: &[u8]) { let _ = pending.verify(raw); }
/// ```
///
/// ```compile_fail
/// use rmrtd_core::{pace::PaceCamEvidence, security::card_security::CardSecurity};
/// fn bypass(pending: PaceCamEvidence, parsed: &CardSecurity) { let _ = pending.verify(parsed); }
/// ```
pub struct PaceCamEvidence {
    suite: PaceSuite,
    scalar: GroupScalar,
    mapping: GroupElement,
    binding: SecretBytes,
}
impl PaceCamEvidence {
    pub(super) fn decrypt(
        suite: PaceSuite,
        key: &DerivedKey,
        mapping: GroupElement,
        encrypted: &[u8],
        binding: &[u8],
    ) -> Result<Self, Reason> {
        let key = SecretBytes::from_slice(key.expose_secret())?;
        // ICAO 9303-11 4.4.3.5.3/.4 (Amendment 2): method-2 padding,
        // CBC IV = E(KSEnc, FF...FF), then an exact-width field-element value.
        let iv = cipher_no_padding(
            suite.kdf(),
            CipherDirection::Encrypt,
            BlockMode::Ecb,
            &key,
            &[],
            &[0xff; 16],
        )?;
        let padded = cipher_no_padding(
            suite.kdf(),
            CipherDirection::Decrypt,
            BlockMode::Cbc,
            &key,
            &iv,
            encrypted,
        )?;
        let value = unpad_method2(&padded, PaddingBlock::Aes16)?;
        let scalar = suite.group()?.scalar(value)?;
        Ok(Self {
            suite,
            scalar,
            mapping,
            binding: SecretBytes::from_slice(binding)?,
        })
    }
    pub fn suite(&self) -> PaceSuite {
        self.suite
    }
    pub fn transcript_binding(&self) -> &[u8] {
        self.binding.expose_secret()
    }
    /// Verify the full mapping-key equation against the selected, issuer-
    /// authenticated key. No raw SPKI, parsed CMS or boolean bypass is accepted.
    /// This local protocol result is not a remotely attestable holder claim.
    pub fn verify(
        self,
        authenticated: &AuthenticatedContent,
    ) -> Result<PaceCamVerification, Reason> {
        self.verify_inner(authenticated)
            .map_err(|_| Reason::ChipEvidence)
    }
    fn verify_inner(
        self,
        authenticated: &AuthenticatedContent,
    ) -> Result<PaceCamVerification, Reason> {
        let infos = authenticated
            .security_infos()
            .map_err(|_| Reason::ChipEvidence)?;
        let identifier = Some(u32::from(self.suite.domain().id()));
        let mut selected_pace = false;
        let mut key = None;
        for entry in infos.entries() {
            if entry.oid_value() == self.suite.oid_value()
                && entry.identifier().map_err(|_| Reason::ChipEvidence)? == identifier
            {
                selected_pace = true;
            }
            // ICAO 9303-11 9.2.1 binds CAM parameterID to the static keyID.
            if entry.protocol() == SecurityProtocol::ChipAuthenticationKey(Agreement::Ecdh)
                && entry.identifier().map_err(|_| Reason::ChipEvidence)? == identifier
            {
                if key.is_some() {
                    return Err(Reason::ChipEvidence);
                }
                key = Some(entry);
            }
        }
        let key = key.ok_or(Reason::ChipEvidence)?;
        if !selected_pace {
            return Err(Reason::ChipEvidence);
        }
        check_domain(
            self.suite,
            key.domain()
                .map_err(|_| Reason::ChipEvidence)?
                .ok_or(Reason::ChipEvidence)?,
        )?;
        let public = self.suite.group()?.element(
            key.public_key_bits()
                .map_err(|_| Reason::ChipEvidence)?
                .ok_or(Reason::ChipEvidence)?,
        )?;
        let expected = self.scalar.multiply(&public)?;
        // ICAO 9303-11 4.4.3.5.2: compare the complete point, including y.
        // Comparing only ECDH x would also accept the negated mapping key.
        if !rmrtd_crypto::ct_eq(expected.encoding(), self.mapping.encoding()) {
            return Err(Reason::ChipEvidence);
        }
        let document = digest_parts(
            DigestAlgorithm::Sha256,
            &[authenticated.content(), authenticated.signer_certificate()],
        )?;
        Ok(PaceCamVerification {
            suite: self.suite,
            transcript: self.binding,
            document: SecretBytes::from_slice(&document)?,
        })
    }
}
/// In-process verification bound to a PACE transcript and authenticated issuer
/// content. Server-side freshness/challenge policy is a separate trust boundary.
pub struct PaceCamVerification {
    suite: PaceSuite,
    transcript: SecretBytes,
    document: SecretBytes,
}
impl PaceCamVerification {
    pub fn suite(&self) -> PaceSuite {
        self.suite
    }
    pub fn transcript_binding(&self) -> &[u8] {
        self.transcript.expose_secret()
    }
    pub fn document_binding(&self) -> &[u8] {
        self.document.expose_secret()
    }
}
fn check_domain(suite: PaceSuite, domain: DomainParametersView<'_>) -> Result<(), Reason> {
    let group = suite.group()?;
    let valid = match domain {
        DomainParametersView::Standardized(id) => id == suite.domain(),
        DomainParametersView::Named { oid } => {
            Some(oid) == crate::security::infos::shared_curve_oid(suite.domain().id())
        }
        DomainParametersView::Ec(value) => {
            let (a, b) = group.curve_coefficients().ok_or(Reason::Domain)?;
            value.p() == group.modulus()
                && value.a() == a
                && value.b() == b
                && value.generator() == group.standard_generator_encoding()
                && value.order() == group.order()
                && value.cofactor().is_none_or(|cofactor| cofactor == [1])
        }
        DomainParametersView::Dh(_) => false,
    };
    if valid { Ok(()) } else { Err(Reason::Domain) }
}
impl zeroize::ZeroizeOnDrop for PaceCamEvidence {}
impl zeroize::ZeroizeOnDrop for PaceCamVerification {}
