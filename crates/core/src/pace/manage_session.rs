// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{PaceAuthorityReferences, PaceCamEvidence, PaceErrorReason as Reason, PaceSuite};
use crate::security::secure_messaging::SecureMessagingKeys;
use rmrtd_crypto::primitives::DerivedKey;

/// Mutually authenticated PACE result. CAM evidence remains pending until it is
/// checked against authenticated CardSecurity; this is not a holder identity.
pub struct PaceSession {
    pub(super) suite: PaceSuite,
    pub(super) encryption: DerivedKey,
    pub(super) authentication: DerivedKey,
    pub(super) cam: Option<PaceCamEvidence>,
    pub(super) authorities: PaceAuthorityReferences,
    pub(super) chip_identifier: rmrtd_crypto::primitives::SecretBytes,
}
impl PaceSession {
    pub(crate) fn ta_chip_identifier(&self) -> &[u8] {
        self.chip_identifier.expose_secret()
    }
    pub fn suite(&self) -> PaceSuite {
        self.suite
    }
    pub fn encryption_key(&self) -> &[u8] {
        self.encryption.expose_secret()
    }
    pub fn authentication_key(&self) -> &[u8] {
        self.authentication.expose_secret()
    }
    pub fn authority_references(&self) -> &PaceAuthorityReferences {
        &self.authorities
    }
    pub fn into_parts(
        self,
    ) -> Result<
        (
            SecureMessagingKeys,
            Option<PaceCamEvidence>,
            PaceAuthorityReferences,
        ),
        Reason,
    > {
        let (suite, policy) = self.suite.sm();
        let width = self.suite.block().bytes();
        // ICAO 9303-11 9.8.6.3/9.8.7.3: PACE starts a fresh zero SSC.
        let keys = SecureMessagingKeys::new(
            suite,
            self.encryption.expose_secret(),
            self.authentication.expose_secret(),
            &[0; 16][..width],
            policy,
        )?;
        Ok((keys, self.cam, self.authorities))
    }
}
impl zeroize::ZeroizeOnDrop for PaceSession {}
impl std::fmt::Debug for PaceSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PaceSession([REDACTED])")
    }
}
