// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    PaceAuthentication, PaceCommand, PaceError, PaceErrorReason as Reason, PaceStage, PaceSuite,
    wire,
};
use rmrtd_crypto::{
    prime_groups::{GroupElement, GroupScalar},
    primitives::{DesParity, KeyPurpose, SecretBytes, derive_key},
};
use secrecy::ExposeSecret;

/// Fresh anonymous agreement over the mapped generator. No private-key getter,
/// clone or reusable completion method can fork this exchange.
pub struct PaceAgreement {
    suite: PaceSuite,
    private: GroupScalar,
    public: GroupElement,
    chip_mapping: Option<GroupElement>,
}
impl PaceAgreement {
    pub(super) fn start(
        suite: PaceSuite,
        private: GroupScalar,
        generator: GroupElement,
        chip_mapping: Option<GroupElement>,
    ) -> Result<Self, Reason> {
        let public = private.multiply(&generator)?;
        Ok(Self {
            suite,
            private,
            public,
            chip_mapping,
        })
    }
    pub fn command(&self) -> Result<PaceCommand, PaceError> {
        let result = self.suite.public_octets(&self.public).and_then(|public| {
            PaceCommand::general_authenticate(self.suite, PaceStage::Agreement, public)
        });
        result.map_err(|reason| PaceStage::Agreement.failure(reason))
    }
    pub fn accept(self, response: &[u8]) -> Result<PaceAuthentication, PaceError> {
        self.accept_inner(response)
            .map_err(|reason| PaceStage::Agreement.failure(reason))
    }
    fn accept_inner(self, response: &[u8]) -> Result<PaceAuthentication, Reason> {
        let value = wire::response_value(wire::response_data(response)?, 0x84)?;
        let peer = self.suite.decode_public(value)?;
        // ICAO 9303-11 4.4.1/4.4.5: enforce the public-key inequality before
        // deriving keys. Compare canonical values, including DH padding.
        if rmrtd_crypto::ct_eq(self.public.encoding(), peer.encoding()) {
            return Err(Reason::Reflection);
        }
        let shared = self.private.multiply(&peer)?;
        let encoded = shared.agreement_secret()?;
        let secret = SecretBytes::from_slice(encoded.expose_secret())?;
        let encryption = derive_key(
            &secret,
            None,
            self.suite.kdf(),
            KeyPurpose::Encryption,
            DesParity::Odd,
        )?;
        let authentication = derive_key(
            &secret,
            None,
            self.suite.kdf(),
            KeyPurpose::Authentication,
            DesParity::Odd,
        )?;
        PaceAuthentication::start(
            self.suite,
            encryption,
            authentication,
            self.public,
            peer,
            self.chip_mapping,
        )
    }
}
impl zeroize::ZeroizeOnDrop for PaceAgreement {}
