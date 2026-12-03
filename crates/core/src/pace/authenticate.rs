// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    PaceAuthorityReferences, PaceCamEvidence, PaceCommand, PaceError, PaceErrorReason as Reason,
    PaceSession, PaceStage, PaceSuite, wire,
};
use rmrtd_crypto::{
    prime_groups::GroupElement,
    primitives::{
        DerivedKey, DigestAlgorithm, KdfSuite, MacAlgorithm, SecretBytes, compute_mac, digest_parts,
    },
};

/// Pending mutual authentication. Session keys cannot be handed off until the
/// consuming `finish` verifies the card token for this exact ephemeral key.
///
/// ```compile_fail
/// use rmrtd_core::pace::PaceAuthentication;
/// fn replay(state: PaceAuthentication, response: &[u8]) {
///     let _ = state.finish(response);
///     let _ = state.finish(response);
/// }
/// ```
pub struct PaceAuthentication {
    suite: PaceSuite,
    encryption: DerivedKey,
    authentication: DerivedKey,
    sent: SecretBytes,
    expected: SecretBytes,
    binding: SecretBytes,
    chip_mapping: Option<GroupElement>,
    chip_identifier: SecretBytes,
}
impl PaceAuthentication {
    pub(super) fn start(
        suite: PaceSuite,
        encryption: DerivedKey,
        authentication: DerivedKey,
        local: GroupElement,
        peer: GroupElement,
        chip_mapping: Option<GroupElement>,
    ) -> Result<Self, Reason> {
        let sent = token(suite, &authentication, &peer)?;
        let expected = token(suite, &authentication, &local)?;
        // Local evidence binding, not an extra PACE wire/KDF input. Group and
        // suite fix every component width, including optional CAM mapping data.
        let binding = digest_parts(
            DigestAlgorithm::Sha256,
            &[
                b"rmrtd PACE transcript v1",
                suite.oid_value(),
                &[suite.domain().id()],
                local.encoding(),
                peer.encoding(),
                chip_mapping
                    .as_ref()
                    .map_or(&[][..], GroupElement::encoding),
            ],
        )?;
        Ok(Self {
            suite,
            encryption,
            authentication,
            sent,
            expected,
            binding: SecretBytes::from_slice(&binding)?,
            chip_mapping,
            chip_identifier: crate::security::infos::compress_public(&peer)?,
        })
    }
    pub fn command(&self) -> Result<PaceCommand, PaceError> {
        PaceCommand::general_authenticate(
            self.suite,
            PaceStage::Authentication,
            self.sent.expose_secret(),
        )
        .map_err(|reason| PaceStage::Authentication.failure(reason))
    }
    pub fn finish(self, response: &[u8]) -> Result<PaceSession, PaceError> {
        self.finish_inner(response)
            .map_err(|reason| PaceStage::Authentication.failure(reason))
    }
    fn finish_inner(self, response: &[u8]) -> Result<PaceSession, Reason> {
        let view = wire::authentication_response(self.suite, wire::response_data(response)?)?;
        if !rmrtd_crypto::ct_eq(view.token, self.expected.expose_secret()) {
            return Err(Reason::Authentication);
        }
        let cam = match (self.chip_mapping, view.encrypted_cam) {
            (Some(mapping), Some(encrypted)) => {
                let binding = digest_parts(
                    DigestAlgorithm::Sha256,
                    &[
                        self.binding.expose_secret(),
                        self.sent.expose_secret(),
                        view.token,
                        encrypted,
                    ],
                )?;
                Some(
                    PaceCamEvidence::decrypt(
                        self.suite,
                        &self.encryption,
                        mapping,
                        encrypted,
                        &binding,
                    )
                    .map_err(|_| Reason::ChipEvidence)?,
                )
            }
            (None, None) => None,
            _ => return Err(Reason::ChipEvidence),
        };
        Ok(PaceSession {
            suite: self.suite,
            encryption: self.encryption,
            authentication: self.authentication,
            cam,
            authorities: PaceAuthorityReferences::new(view.current_car, view.previous_car)?,
            chip_identifier: self.chip_identifier,
        })
    }
}
fn token(suite: PaceSuite, key: &DerivedKey, public: &GroupElement) -> Result<SecretBytes, Reason> {
    let input = suite.authentication_input(public)?;
    let algorithm = if suite.kdf() == KdfSuite::TripleDes {
        MacAlgorithm::RetailDesMethod2
    } else {
        MacAlgorithm::AesCmac
    };
    let key = SecretBytes::from_slice(key.expose_secret())?;
    // ICAO 9303-11 4.4.3.4: no application padding for AES-CMAC;
    // retail MAC applies its specified method-2 padding inside the primitive.
    let full = compute_mac(algorithm, &key, &input)?;
    Ok(SecretBytes::from_slice(
        full.get(..8).ok_or(Reason::Length)?,
    )?)
}
impl zeroize::ZeroizeOnDrop for PaceAuthentication {}
