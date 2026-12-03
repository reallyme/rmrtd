// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    PaceCommand, PaceError, PaceErrorReason as Reason, PaceStage, PaceStaticKey, PaceSuite,
    mapping::PaceMapping, wire,
};
use rmrtd_crypto::random::{RngOutputKind, SecureRandom, fill_random_with};
use rmrtd_crypto::{
    key_random::{KeyRandomError, KeyRng},
    prime_groups::GroupScalar,
};

/// Nonce request state, obtainable only after successful MSE:Set AT.
pub struct PaceNonce {
    pub(super) key: PaceStaticKey,
}
impl PaceNonce {
    pub fn command(&self) -> Result<PaceCommand, PaceError> {
        PaceCommand::general_authenticate(self.key.suite(), PaceStage::Nonce, &[])
            .map_err(|reason| PaceStage::Nonce.failure(reason))
    }
    pub fn accept(
        self,
        response: &[u8],
        rng: &mut impl SecureRandom,
    ) -> Result<PaceMapping, PaceError> {
        let nonce = (|| {
            let data = wire::response_data(response)?;
            let encrypted = wire::response_value(data, 0x80)?;
            self.key.decrypt_nonce(encrypted)
        })()
        .map_err(|reason| PaceStage::Nonce.failure(reason))?;
        PaceMapping::start(self.key.suite(), nonce, rng)
            .map_err(|reason| PaceStage::Mapping.failure(reason))
    }
}
impl zeroize::ZeroizeOnDrop for PaceNonce {}

struct GroupRandom<'a, R>(&'a mut R);
impl<R: SecureRandom> KeyRng for GroupRandom<'_, R> {
    fn fill(&mut self, destination: &mut [u8]) -> Result<(), KeyRandomError> {
        fill_random_with(self.0, destination, RngOutputKind::Generic)
            .map_err(|_| KeyRandomError::PROVIDER_RANDOMNESS_UNAVAILABLE)
    }
}
pub(super) fn scalar(suite: PaceSuite, rng: &mut impl SecureRandom) -> Result<GroupScalar, Reason> {
    suite
        .group()?
        .random_scalar(&mut GroupRandom(rng))
        .map_err(|error| match error.reason() {
            rmrtd_crypto::CryptoErrorReason::ProviderRandomnessUnavailable => Reason::Random,
            _ => error.into(),
        })
}
