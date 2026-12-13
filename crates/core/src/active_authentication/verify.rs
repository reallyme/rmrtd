// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{AaAlgorithm, AaErrorReason as R, AaKey, AaNonce, AaResponse, SignatureVerifiedAa};
use rmrtd_crypto::active_authentication::AaCryptoProvider;
use rmrtd_crypto::primitives::{DigestAlgorithm, SecretBytes, digest_parts};

impl AaKey {
    pub fn verify_response(
        &self,
        response: &AaResponse,
        provider: &impl AaCryptoProvider,
    ) -> Result<SignatureVerifiedAa, R> {
        if response.signature().len() != self.parameters.signature_bytes()? {
            return Err(R::Length);
        }
        let key = self.public_key()?;
        let digest = match self.algorithm {
            AaAlgorithm::RsaRecovery => {
                let representatives = provider.rsa_representatives(&key, response.signature())?;
                // ISO/IEC 9796-2 B.4 can yield the complementary representative;
                // ICAO RF/Protocol Testing Part 4 v2.11, 7.5.9 and 7.5.11
                // exercise B.6 and B.4 respectively.
                let ordinary =
                    self.verify_representative(representatives.ordinary(), response.nonce());
                let complement =
                    self.verify_representative(representatives.complement(), response.nonce());
                if ordinary.is_err() && complement.is_err() {
                    return Err(
                        if ordinary == Err(R::Policy) || complement == Err(R::Policy) {
                            R::Policy
                        } else {
                            R::Signature
                        },
                    );
                }
                ordinary.or(complement)?
            }
            AaAlgorithm::Ecdsa(hash) => {
                provider.verify_ec(&key, hash, response.nonce().bytes(), response.signature())?;
                hash
            }
        };
        let hash = digest_parts(DigestAlgorithm::Sha256, &[key.raw()])?;
        Ok(SignatureVerifiedAa {
            nonce: AaNonce::from_slice(response.nonce().bytes())?,
            key_sha256: SecretBytes::from_slice(&hash)?,
            algorithm: self.algorithm,
            digest,
        })
    }
    fn verify_representative(&self, encoded: &[u8], nonce: &AaNonce) -> Result<DigestAlgorithm, R> {
        // ICAO 9303-11 6.1.2.2 fills M1 to capacity: header 6A, an
        // implicit SHA-1 trailer BC, or an explicit SHA-2 trailer xxCC.
        if encoded.first() != Some(&0x6a) {
            return Err(R::Signature);
        }
        let (hash, trailer) = match encoded.last() {
            Some(0xbc) => (DigestAlgorithm::Sha1, 1_usize),
            Some(0xcc) => {
                let code = encoded
                    .len()
                    .checked_sub(2)
                    .and_then(|offset| encoded.get(offset))
                    .ok_or(R::Signature)?;
                let hash = match code {
                    0x38 => DigestAlgorithm::Sha224,
                    0x34 => DigestAlgorithm::Sha256,
                    0x36 => DigestAlgorithm::Sha384,
                    0x35 => DigestAlgorithm::Sha512,
                    _ => return Err(R::Signature),
                };
                (hash, 2)
            }
            _ => return Err(R::Signature),
        };
        self.policy.check_rsa_hash(hash)?;
        let end = encoded.len().checked_sub(trailer).ok_or(R::Signature)?;
        let start = end.checked_sub(hash.output_bytes()).ok_or(R::Signature)?;
        if start <= 1 {
            return Err(R::Signature);
        }
        let recovered = encoded.get(1..start).ok_or(R::Signature)?;
        let expected = digest_parts(hash, &[recovered, nonce.bytes()])?;
        if !rmrtd_crypto::ct_eq(&expected, encoded.get(start..end).ok_or(R::Signature)?) {
            return Err(R::Signature);
        }
        Ok(hash)
    }
}

#[cfg(test)]
#[path = "verification/tests/test_verification.rs"]
mod tests;
