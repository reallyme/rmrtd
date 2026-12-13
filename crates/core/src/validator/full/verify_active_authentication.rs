// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::active_authentication::{AaAlgorithm, AaErrorReason, AaKey, AaPolicy, AaResponse};
use crate::errors::{ErrorReason, PassportValidationError};
use openssl::pkey::{PKey, Public};
use rmrtd_crypto::active_authentication::HostAaCrypto;
use rmrtd_crypto::primitives::DigestAlgorithm;
use rmrtd_proto::{IssuanceRequest, PassportEvidence};
const MAX_AA_PUBLIC_KEY_PEM_BYTES: usize = 8192;

// This adapter reports signature validity only. The enclosing full validator
// authenticates the SOD/DG hashes; only the server challenge API adds freshness.
pub(super) fn verify_active_authentication_input(
    request: &IssuanceRequest,
    evidence: &PassportEvidence,
    dg15: Option<&[u8]>,
    dg14: Option<&[u8]>,
) -> Result<bool, PassportValidationError> {
    if request.challenge_proof.as_option().is_none() && evidence.aa_signature.is_none() {
        return Ok(false);
    }
    let proof = request.challenge_proof.as_option().ok_or_else(missing)?;
    crate::challenge::validate_aa_evidence_lengths(proof, evidence)
        .map_err(PassportValidationError::ActiveAuthentication)?;
    let nonce = proof.challenge_nonce.as_slice();
    if nonce.len() != crate::active_authentication::AA_NONCE_BYTES {
        return Err(map_error(AaErrorReason::Length));
    }
    let key = AaKey::parse(
        dg15.ok_or_else(missing)?,
        dg14,
        AaPolicy::AllowReducedStrengthRsa,
        &HostAaCrypto,
    )
    .map_err(map_error)?;
    let declared = declared_hash(proof.signature_alg.as_str(), key.algorithm())?;
    let signature = proof.challenge_signature.as_slice();
    if let Some(value) = evidence.auth_data.as_ref()
        && !rmrtd_crypto::ct_eq(value, nonce)
    {
        return Err(integrity());
    }
    if let Some(value) = evidence.aa_signature.as_ref()
        && !rmrtd_crypto::ct_eq(value, signature)
    {
        return Err(integrity());
    }
    let response = AaResponse::new(nonce, signature).map_err(map_error)?;
    let verified = key
        .verify_response(&response, &HostAaCrypto)
        .map_err(map_error)?;
    if verified.digest() != declared {
        return Err(integrity());
    }
    Ok(true)
}
pub(super) fn verify_rsa_iso9796_2_signature(
    key: &PKey<Public>,
    signature: &[u8],
    nonce: &[u8],
    label: &str,
) -> Result<(), PassportValidationError> {
    let der = zeroize::Zeroizing::new(key.public_key_to_der().map_err(|_| integrity())?);
    let envelope = crate::dg::encoding::encode_lds_envelope(0x6f, &der).map_err(|_| integrity())?;
    let key = AaKey::parse(
        &envelope,
        None,
        AaPolicy::AllowReducedStrengthRsa,
        &HostAaCrypto,
    )
    .map_err(map_error)?;
    let hash = declared_hash(label, key.algorithm())?;
    let response = AaResponse::new(nonce, signature).map_err(map_error)?;
    let verified = key
        .verify_response(&response, &HostAaCrypto)
        .map_err(map_error)?;
    if verified.digest() != hash {
        return Err(integrity());
    }
    Ok(())
}
/// Compatibility signature check only; this does not establish issuer trust or freshness.
pub fn verify_rsa_iso9796_2_signature_with_public_key_pem(
    key: &[u8],
    signature: &[u8],
    nonce: &[u8],
    label: &str,
) -> Result<(), PassportValidationError> {
    if key.len() > MAX_AA_PUBLIC_KEY_PEM_BYTES {
        return Err(map_error(AaErrorReason::Length));
    }
    let public = PKey::public_key_from_pem(key).map_err(|_| map_error(AaErrorReason::Key))?;
    verify_rsa_iso9796_2_signature(&public, signature, nonce, label)
}
fn declared_hash(
    label: &str,
    algorithm: AaAlgorithm,
) -> Result<DigestAlgorithm, PassportValidationError> {
    use DigestAlgorithm::{Sha1, Sha224, Sha256, Sha384, Sha512};
    let hash = match (algorithm, label) {
        (AaAlgorithm::RsaRecovery, "RS_ISO9796_2_SHA1") => Sha1,
        (AaAlgorithm::RsaRecovery, "RS_ISO9796_2_SHA224") => Sha224,
        (AaAlgorithm::RsaRecovery, "RS_ISO9796_2_SHA256") => Sha256,
        (AaAlgorithm::RsaRecovery, "RS_ISO9796_2_SHA384") => Sha384,
        (AaAlgorithm::RsaRecovery, "RS_ISO9796_2_SHA512") => Sha512,
        (AaAlgorithm::Ecdsa(Sha224), "ES224") => Sha224,
        (AaAlgorithm::Ecdsa(Sha256), "ES256") => Sha256,
        (AaAlgorithm::Ecdsa(Sha384), "ES384") => Sha384,
        (AaAlgorithm::Ecdsa(Sha512), "ES512") => Sha512,
        _ => return Err(map_error(AaErrorReason::Algorithm)),
    };
    Ok(hash)
}
fn map_error(reason: AaErrorReason) -> PassportValidationError {
    let reason = match reason {
        AaErrorReason::Length | AaErrorReason::Size => ErrorReason::InvalidLength,
        AaErrorReason::Algorithm | AaErrorReason::Policy => ErrorReason::UnsupportedOperation,
        _ => ErrorReason::IntegrityVerificationFailed,
    };
    PassportValidationError::ActiveAuthentication(reason)
}
fn missing() -> PassportValidationError {
    PassportValidationError::ActiveAuthentication(ErrorReason::MissingData)
}
fn integrity() -> PassportValidationError {
    PassportValidationError::ActiveAuthentication(ErrorReason::IntegrityVerificationFailed)
}
