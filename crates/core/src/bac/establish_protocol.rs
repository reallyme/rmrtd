// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{BacErrorReason, BacKey, BacRetryPolicy, BacTransport, apdu};
use rmrtd_crypto::primitives::{
    BlockMode, CipherDirection, DerivedKey, DesParity, KdfSuite, KeyPurpose, MacAlgorithm,
    SecretBytes, cipher_no_padding, compute_mac, derive_key,
};
use rmrtd_crypto::random::{RngOutputKind, SecureRandom, fill_random_with};
use rmrtd_types::SensitiveBytes;
use zeroize::Zeroizing;
const NONCE_BYTES: usize = 8;
const MATERIAL_BYTES: usize = 16;
const CRYPTOGRAM_BYTES: usize = 32;
const AUTHENTICATION_BYTES: usize = 40;
const ZERO_IV: [u8; NONCE_BYTES] = [0; NONCE_BYTES];
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BacPolicy {
    Disabled,
    Enabled,
}
impl BacPolicy {
    fn check(self) -> Result<(), BacErrorReason> {
        match self {
            Self::Disabled => Err(BacErrorReason::Policy),
            Self::Enabled => Ok(()),
        }
    }
}
pub struct BacStaticKeys {
    encryption: DerivedKey,
    authentication: DerivedKey,
}
impl BacStaticKeys {
    pub fn from_key(key: &BacKey) -> Result<Self, BacErrorReason> {
        let seed = key.key_seed().map_err(BacErrorReason::Key)?;
        Self::from_seed(&seed)
    }
    pub fn from_seed(seed: &[u8]) -> Result<Self, BacErrorReason> {
        if seed.len() != MATERIAL_BYTES {
            return Err(BacErrorReason::Length);
        }
        let seed = SecretBytes::from_slice(seed)?;
        // ICAO 9303-11 9.7.1/9.7.2: counters 1/2, SHA-1, odd DES parity.
        Ok(Self {
            encryption: derive_key(
                &seed,
                None,
                KdfSuite::TripleDes,
                KeyPurpose::Encryption,
                DesParity::Odd,
            )?,
            authentication: derive_key(
                &seed,
                None,
                KdfSuite::TripleDes,
                KeyPurpose::Authentication,
                DesParity::Odd,
            )?,
        })
    }
    pub fn encryption_key(&self) -> &[u8] {
        self.encryption.expose_secret()
    }
    pub fn authentication_key(&self) -> &[u8] {
        self.authentication.expose_secret()
    }
}
/// A single pending exchange. Consuming `finish` erases pending material on
/// success or rejection; a second response cannot be applied to the same state.
///
/// ```compile_fail
/// use rmrtd_core::bac::BacPending;
/// fn replay(pending: BacPending, response: &[u8]) {
///     let _ = pending.finish(response);
///     let _ = pending.finish(response);
/// }
/// ```
pub struct BacPending {
    keys: BacStaticKeys,
    card_nonce: SecretBytes,
    terminal_nonce: SecretBytes,
    terminal_material: SecretBytes,
    command_data: SensitiveBytes,
}
impl BacPending {
    pub fn start(
        keys: BacStaticKeys,
        policy: BacPolicy,
        card_nonce: &[u8],
        rng: &mut impl SecureRandom,
    ) -> Result<Self, BacErrorReason> {
        policy.check()?;
        if card_nonce.len() != NONCE_BYTES {
            return Err(BacErrorReason::Length);
        }
        let mut nonce = Zeroizing::new([0; NONCE_BYTES]);
        let mut material = Zeroizing::new([0; MATERIAL_BYTES]);
        fill_random_with(rng, &mut nonce[..], RngOutputKind::Generic)
            .map_err(|_| BacErrorReason::Random)?;
        fill_random_with(rng, &mut material[..], RngOutputKind::Generic)
            .map_err(|_| BacErrorReason::Random)?;
        // Local reflection hardening: a nonce collision makes the two transcript
        // orders indistinguishable, so this exchange must be abandoned.
        if rmrtd_crypto::ct_eq(&nonce[..], card_nonce) {
            return Err(BacErrorReason::Nonce);
        }
        let mut plaintext = Zeroizing::new([0; CRYPTOGRAM_BYTES]);
        // ICAO 9303-11 4.3.1: RND.IFD || RND.IC || K.IFD; no encryption padding.
        plaintext[..8].copy_from_slice(&nonce[..]);
        plaintext[8..16].copy_from_slice(card_nonce);
        plaintext[16..].copy_from_slice(&material[..]);
        let encrypted = crypt(&keys, CipherDirection::Encrypt, &plaintext[..])?;
        let mac_key = SecretBytes::from_slice(keys.authentication_key())?;
        let mac = compute_mac(MacAlgorithm::RetailDesMethod2, &mac_key, &encrypted)?;
        let mut request = Zeroizing::new(Vec::new());
        request
            .try_reserve_exact(AUTHENTICATION_BYTES)
            .map_err(|_| {
                BacErrorReason::Primitive(
                    rmrtd_crypto::primitives::PrimitiveErrorReason::Allocation,
                )
            })?;
        request.extend_from_slice(&encrypted);
        request.extend_from_slice(&mac);
        Ok(Self {
            keys,
            card_nonce: SecretBytes::from_slice(card_nonce)?,
            terminal_nonce: SecretBytes::from_slice(&nonce[..])?,
            terminal_material: SecretBytes::from_slice(&material[..])?,
            command_data: SensitiveBytes::from_vec(std::mem::take(&mut *request)),
        })
    }
    pub fn command_data(&self) -> &[u8] {
        &self.command_data
    }
    pub fn finish(self, response: &[u8]) -> Result<BacSession, BacErrorReason> {
        if response.len() != AUTHENTICATION_BYTES {
            return Err(BacErrorReason::Length);
        }
        let ciphertext = &response[..CRYPTOGRAM_BYTES];
        let mac_key = SecretBytes::from_slice(self.keys.authentication_key())?;
        let expected = compute_mac(MacAlgorithm::RetailDesMethod2, &mac_key, ciphertext)?;
        // ICAO 9303-11 4.3.1 step 4: authenticate before decryption. Binding
        // both nonces also rejects a reflected request.
        if !rmrtd_crypto::ct_eq(&expected, &response[CRYPTOGRAM_BYTES..]) {
            return Err(BacErrorReason::Authentication);
        }
        let plaintext = crypt(&self.keys, CipherDirection::Decrypt, ciphertext)?;
        let card_matches = rmrtd_crypto::ct_eq(&plaintext[..8], self.card_nonce.expose_secret());
        let terminal_matches =
            rmrtd_crypto::ct_eq(&plaintext[8..16], self.terminal_nonce.expose_secret());
        if !(card_matches & terminal_matches) {
            return Err(BacErrorReason::Nonce);
        }
        let mut seed = Zeroizing::new([0; MATERIAL_BYTES]);
        for ((out, terminal), card) in seed
            .iter_mut()
            .zip(self.terminal_material.expose_secret())
            .zip(&plaintext[16..])
        {
            *out = terminal ^ card;
        }
        let keys = BacStaticKeys::from_seed(&seed[..])?;
        Ok(BacSession {
            keys,
            initial_counter: bac_initial_counter(
                self.card_nonce.expose_secret(),
                self.terminal_nonce.expose_secret(),
            )?,
        })
    }
}
pub fn bac_initial_counter(
    card_nonce: &[u8],
    terminal_nonce: &[u8],
) -> Result<SecretBytes, BacErrorReason> {
    if card_nonce.len() != NONCE_BYTES || terminal_nonce.len() != NONCE_BYTES {
        return Err(BacErrorReason::Length);
    }
    let mut counter = Zeroizing::new([0; NONCE_BYTES]);
    // ICAO 9303-11 9.8.6.3: low four octets of RND.IC, then RND.IFD.
    counter[..4].copy_from_slice(&card_nonce[4..]);
    counter[4..].copy_from_slice(&terminal_nonce[4..]);
    Ok(SecretBytes::from_slice(&counter[..])?)
}
/// Protected handoff to secure messaging. No MRZ key, trust or holder authentication is retained.
pub struct BacSession {
    keys: BacStaticKeys,
    initial_counter: SecretBytes,
}
impl BacSession {
    pub fn encryption_key(&self) -> &[u8] {
        self.keys.encryption_key()
    }
    pub fn authentication_key(&self) -> &[u8] {
        self.keys.authentication_key()
    }
    pub fn expose_initial_counter(&self) -> &[u8] {
        self.initial_counter.expose_secret()
    }
}
pub fn establish_bac(
    keys: BacStaticKeys,
    policy: BacPolicy,
    retry: BacRetryPolicy,
    rng: &mut impl SecureRandom,
    transport: &mut impl BacTransport,
) -> Result<BacSession, BacErrorReason> {
    policy.check()?;
    let nonce = apdu::challenge(transport, retry)?;
    let pending = BacPending::start(keys, policy, &nonce[..], rng)?;
    let response = apdu::authenticate(transport, pending.command_data(), retry)?;
    pending.finish(&response)
}
fn crypt(
    keys: &BacStaticKeys,
    direction: CipherDirection,
    message: &[u8],
) -> Result<SensitiveBytes, BacErrorReason> {
    let key = SecretBytes::from_slice(keys.encryption_key())?;
    Ok(cipher_no_padding(
        KdfSuite::TripleDes,
        direction,
        BlockMode::Cbc,
        &key,
        &ZERO_IV,
        message,
    )?)
}
impl zeroize::ZeroizeOnDrop for BacStaticKeys {}
impl zeroize::ZeroizeOnDrop for BacPending {}
impl zeroize::ZeroizeOnDrop for BacSession {}
macro_rules! redacted {
    ($kind:ty, $label:literal) => {
        impl std::fmt::Debug for $kind {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str($label)
            }
        }
    };
}
redacted!(BacStaticKeys, "BacStaticKeys([REDACTED])");
redacted!(BacPending, "BacPending([REDACTED])");
redacted!(BacSession, "BacSession([REDACTED])");
