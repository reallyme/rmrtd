// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    PaceCommand, PaceError, PaceErrorReason as Reason, PaceStage, PaceSuite,
    agreement::PaceAgreement, integrated, nonce, wire,
};
use crate::security::infos::Mapping;
use rmrtd_crypto::{
    prime_groups::{GroupElement, GroupScalar},
    random::{RngOutputKind, SecureRandom, fill_random_with},
};
use rmrtd_types::SensitiveBytes;
use zeroize::Zeroizing;

enum Material {
    Generic {
        private: GroupScalar,
        public: GroupElement,
    },
    Integrated(SensitiveBytes),
}
/// A single mapping exchange. Nonces and private keys remain protected until
/// the consuming transition clears them on either success or rejection.
pub struct PaceMapping {
    suite: PaceSuite,
    nonce: SensitiveBytes,
    material: Material,
}
impl PaceMapping {
    pub(super) fn start(
        suite: PaceSuite,
        nonce: SensitiveBytes,
        rng: &mut impl SecureRandom,
    ) -> Result<Self, Reason> {
        let material = if suite.mapping() == Mapping::Integrated {
            let mut random = Zeroizing::new([0; 32]);
            let destination = random
                .get_mut(..suite.mapping_nonce_len())
                .ok_or(Reason::Length)?;
            fill_random_with(rng, destination, RngOutputKind::Generic)
                .map_err(|_| Reason::Random)?;
            Material::Integrated(wire::concatenate(&[destination])?)
        } else {
            let private = nonce::scalar(suite, rng)?;
            let public = private.public_element()?;
            Material::Generic { private, public }
        };
        Ok(Self {
            suite,
            nonce,
            material,
        })
    }
    pub fn command(&self) -> Result<PaceCommand, PaceError> {
        let result = (|| {
            let value = match &self.material {
                Material::Generic { public, .. } => self.suite.public_octets(public)?,
                Material::Integrated(nonce) => nonce,
            };
            PaceCommand::general_authenticate(self.suite, PaceStage::Mapping, value)
        })();
        result.map_err(|reason| PaceStage::Mapping.failure(reason))
    }
    pub fn accept(
        self,
        response: &[u8],
        rng: &mut impl SecureRandom,
    ) -> Result<PaceAgreement, PaceError> {
        self.accept_inner(response, rng)
            .map_err(|reason| PaceStage::Mapping.failure(reason))
    }
    fn accept_inner(
        self,
        response: &[u8],
        rng: &mut impl SecureRandom,
    ) -> Result<PaceAgreement, Reason> {
        let value = wire::response_value(wire::response_data(response)?, 0x82)?;
        let (generator, chip_mapping, prior_public) = match self.material {
            Material::Generic { private, public } => {
                let peer = self.suite.decode_public(value)?;
                if rmrtd_crypto::ct_eq(public.encoding(), peer.encoding()) {
                    return Err(Reason::Reflection);
                }
                let shared = private.multiply(&peer)?;
                let group = self.suite.group()?;
                let generator =
                    group.linear_combination(&self.nonce, &group.generator()?, &shared)?;
                let retained = if self.suite.mapping() == Mapping::ChipAuthentication {
                    Some(peer)
                } else {
                    None
                };
                (generator, retained, Some(public))
            }
            Material::Integrated(terminal) => {
                // ICAO 9303-11 4.4.5 Table 4: IM acknowledges tag 82 with an
                // empty value. Received data must not replace the local t.
                if !value.is_empty() {
                    return Err(Reason::Structure);
                }
                (
                    integrated::map(self.suite, &self.nonce, &terminal)?,
                    None,
                    None,
                )
            }
        };
        let fresh = nonce::scalar(self.suite, rng)?;
        // Independent entropy draws must not reuse a mapping private scalar
        // for anonymous agreement, even under a broken entropy adapter.
        if let Some(previous) = prior_public
            && rmrtd_crypto::ct_eq(previous.encoding(), fresh.public_element()?.encoding())
        {
            return Err(Reason::Random);
        }
        PaceAgreement::start(self.suite, fresh, generator, chip_mapping)
    }
}
impl zeroize::ZeroizeOnDrop for PaceMapping {}
