// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{CaCommand, CaErrorReason as R, CaKey, CaSuite, CaWireMode};
use rmrtd_crypto::{
    CryptoErrorReason,
    key_random::{KeyRandomError, KeyRng},
    prime_groups::GroupElement,
    primitives::{
        DerivedKey, DesParity, DigestAlgorithm, KeyPurpose, SecretBytes, derive_key, digest_parts,
        trim_leading_zeroes,
    },
    random::{RngOutputKind, SecureRandom, fill_random_with},
};
use secrecy::ExposeSecret;
/// One prepared exchange. The private scalar is erased immediately after deriving
/// protected session keys. Neither keys nor a reusable scalar can be exported.
/// ```compile_fail
/// use rmrtd_core::chip_authentication::CaAgreement;
/// fn duplicate(value:CaAgreement){let _=value.clone();}
/// ```
pub struct CaAgreement {
    pub(super) suite: CaSuite,
    pub(super) public: GroupElement,
    pub(super) key_id: zeroize::Zeroizing<Option<u32>>,
    pub(super) encryption: DerivedKey,
    pub(super) authentication: DerivedKey,
    pub(super) compressed: SecretBytes,
}
struct Random<'a, R>(&'a mut R);
impl<R: SecureRandom> KeyRng for Random<'_, R> {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), KeyRandomError> {
        fill_random_with(self.0, out, RngOutputKind::Generic)
            .map_err(|_| KeyRandomError::PROVIDER_RANDOMNESS_UNAVAILABLE)
    }
}
impl CaAgreement {
    pub(super) fn start(key: &CaKey, rng: &mut impl SecureRandom) -> Result<Self, R> {
        let group = key.suite.group()?;
        let scalar = group
            .random_scalar(&mut Random(rng))
            .map_err(|e| match e.reason() {
                CryptoErrorReason::ProviderRandomnessUnavailable => R::Random,
                _ => e.into(),
            })?;
        let public = scalar.public_element()?;
        if rmrtd_crypto::ct_eq(public.encoding(), key.public_value()) {
            return Err(R::Reflection);
        }
        let shared = scalar.multiply(&key.chip)?;
        let encoded = shared.agreement_secret()?;
        let seed = SecretBytes::from_slice(encoded.expose_secret())?;
        let encryption = derive_key(
            &seed,
            None,
            key.suite.kdf(),
            KeyPurpose::Encryption,
            DesParity::Odd,
        )?;
        let authentication = derive_key(
            &seed,
            None,
            key.suite.kdf(),
            KeyPurpose::Authentication,
            DesParity::Odd,
        )?;
        let compressed = crate::security::infos::compress_public(&public)?;
        Ok(Self {
            suite: key.suite,
            public,
            key_id: zeroize::Zeroizing::new(key.key_id),
            encryption,
            authentication,
            compressed,
        })
    }
    pub fn suite(&self) -> CaSuite {
        self.suite
    }
    pub fn public_value(&self) -> &[u8] {
        if self.public.group().is_elliptic_curve() {
            self.public.encoding()
        } else {
            trim_leading_zeroes(self.public.encoding())
        }
    }
    pub fn compressed_public_key(&self) -> &[u8] {
        self.compressed.expose_secret()
    }
    pub fn commands(&self, wire: CaWireMode) -> Result<Vec<CaCommand>, R> {
        super::wire::commands(self, wire)
    }
    // ECDH points P and -P yield the same shared x and therefore the same
    // channel keys/SSC stream. Reserve their common fixed-width public x;
    // distinct point encodings alone do not establish a fresh agreement.
    pub(super) fn fingerprint(&self) -> Result<[u8; 32], R> {
        digest_parts(
            DigestAlgorithm::Sha256,
            &[
                b"rmrtd CA ephemeral v1",
                &[self.suite.domain().id()],
                if self.public.group().is_elliptic_curve() {
                    self.compressed.expose_secret()
                } else {
                    self.public_value()
                },
            ],
        )?
        .as_slice()
        .try_into()
        .map_err(|_| R::Length)
    }
}
impl zeroize::ZeroizeOnDrop for CaAgreement {}
