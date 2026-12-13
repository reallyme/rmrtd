// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    DigestAlgorithm, PrimitiveErrorReason as Reason, PublicKeyInfoView, SignatureScheme,
    SignatureVerifier, VerificationPolicy,
};
use openssl::hash::MessageDigest;
use openssl::pkey::{Id, PKey};
use openssl::rsa::Padding;
use openssl::sign::{RsaPssSaltlen, Verifier};
pub struct HostSignatureVerifier;
fn digest(algorithm: DigestAlgorithm) -> MessageDigest {
    match algorithm {
        DigestAlgorithm::Sha1 => MessageDigest::sha1(),
        DigestAlgorithm::Sha224 => MessageDigest::sha224(),
        DigestAlgorithm::Sha256 => MessageDigest::sha256(),
        DigestAlgorithm::Sha384 => MessageDigest::sha384(),
        DigestAlgorithm::Sha512 => MessageDigest::sha512(),
    }
}
impl SignatureVerifier for HostSignatureVerifier {
    fn verify(
        &self,
        key: &PublicKeyInfoView<'_>,
        scheme: SignatureScheme,
        message: &[u8],
        signature: &[u8],
        policy: VerificationPolicy,
    ) -> Result<(), Reason> {
        policy.check(key, scheme, message, signature)?;
        let validated = super::ValidatedPublicKeyInfo::parse(key.raw())?;
        let key = PKey::public_key_from_der(key.raw()).map_err(|_| Reason::PublicKey)?;
        match scheme {
            SignatureScheme::Ecdsa(_) => {
                if key.id() != Id::EC {
                    return Err(Reason::PublicKey);
                }
                let ec = key.ec_key().map_err(|_| Reason::PublicKey)?;
                ec.check_key().map_err(|_| Reason::PublicKey)?;
                let mut order = openssl::bn::BigNum::new().map_err(|_| Reason::Provider)?;
                let mut ctx = openssl::bn::BigNumContext::new().map_err(|_| Reason::Provider)?;
                ec.group()
                    .order(&mut order, &mut ctx)
                    .map_err(|_| Reason::Domain)?;
                let encoded_order = rmrtd_types::SensitiveBytes::from_vec(order.to_vec());
                match super::signature_der_to_fixed(
                    validated.group().ok_or(Reason::Domain)?,
                    signature,
                ) {
                    Ok(_) => {}
                    Err(Reason::Unsupported) => {
                        super::EcdsaSignatureView::from_der(signature, &encoded_order)?;
                    }
                    Err(reason) => return Err(reason),
                }
                if key.bits() < policy.minimum_ec_bits || key.bits() > 521 {
                    return Err(Reason::Policy);
                }
            }
            _ => {
                if !matches!(key.id(), Id::RSA | Id::RSA_PSS)
                    || (matches!(scheme, SignatureScheme::RsaPkcs1(_)) && key.id() != Id::RSA)
                {
                    return Err(Reason::PublicKey);
                }
            }
        }
        let mut verifier =
            Verifier::new(digest(scheme.digest()), &key).map_err(|_| Reason::Provider)?;
        if let SignatureScheme::RsaPss {
            mgf_hash,
            salt_length,
            ..
        } = scheme
        {
            verifier
                .set_rsa_padding(Padding::PKCS1_PSS)
                .map_err(|_| Reason::Provider)?;
            verifier
                .set_rsa_mgf1_md(digest(mgf_hash))
                .map_err(|_| Reason::Provider)?;
            verifier
                .set_rsa_pss_saltlen(RsaPssSaltlen::custom(
                    i32::try_from(salt_length).map_err(|_| Reason::Length)?,
                ))
                .map_err(|_| Reason::Provider)?;
        }
        verifier.update(message).map_err(|_| Reason::Provider)?;
        if !verifier
            .verify(signature)
            .map_err(|_| Reason::Verification)?
        {
            return Err(Reason::Verification);
        }
        Ok(())
    }
}
