// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::active_authentication::verify_rsa_iso9796_2_signature;

use super::{enforce_dg14_strong_crypto_policy, verify_active_authentication_input};
use crate::errors::{ErrorReason, PassportValidationError};
use openssl::pkey::PKey;
use openssl::rsa::{Padding, Rsa};
use rmrtd_proto::{ActiveAuthenticationProof, IssuanceRequest};
use sha1::{Digest, Sha1};

fn x509_proc(
    context: crate::errors::ValidationContext,
    reason: ErrorReason,
) -> PassportValidationError {
    PassportValidationError::X509ProcessingContext { context, reason }
}

fn build_iso9796_sha1_block(modulus_len: usize, message: &[u8], challenge: &[u8]) -> Vec<u8> {
    let digest = Sha1::digest([message, challenge].concat());
    let mut block = Vec::with_capacity(modulus_len);
    block.push(0x6A);
    block.extend_from_slice(message);
    block.extend_from_slice(&digest);
    block.push(0xBC);
    block
}

fn encode_der_length(len: usize) -> Vec<u8> {
    if len <= 0x7F {
        return vec![len as u8];
    }
    let bytes = len.to_be_bytes();
    let start = bytes
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(bytes.len() - 1);
    let used = &bytes[start..];
    let mut out = Vec::with_capacity(1 + used.len());
    out.push(0x80 | (used.len() as u8));
    out.extend_from_slice(used);
    out
}

fn tlv(tag: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(tag.len() + value.len() + 4);
    out.extend_from_slice(tag);
    out.extend_from_slice(&encode_der_length(value.len()));
    out.extend_from_slice(value);
    out
}

fn oid_value(arcs: &[u32]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push((arcs[0] * 40 + arcs[1]) as u8);
    for arc in arcs.iter().skip(2) {
        let mut stack = Vec::new();
        let mut v = *arc;
        stack.push((v & 0x7F) as u8);
        v >>= 7;
        while v > 0 {
            stack.push(((v & 0x7F) as u8) | 0x80);
            v >>= 7;
        }
        stack.reverse();
        out.extend_from_slice(&stack);
    }
    out
}

fn oid_tlv(oid: &str) -> Vec<u8> {
    let arcs = oid
        .split('.')
        .map(|part| part.parse::<u32>().unwrap_or(0))
        .collect::<Vec<_>>();
    tlv(&[0x06], &oid_value(&arcs))
}

fn integer_tlv(value: u8) -> Vec<u8> {
    tlv(&[0x02], &[value])
}

fn build_security_info_sequence(
    oid: &str,
    required_data: &[u8],
    optional_data: Option<&[u8]>,
) -> Vec<u8> {
    let mut seq = Vec::new();
    seq.extend_from_slice(&oid_tlv(oid));
    seq.extend_from_slice(required_data);
    if let Some(opt) = optional_data {
        seq.extend_from_slice(opt);
    }
    tlv(&[0x30], &seq)
}

fn build_dg14(children: &[Vec<u8>]) -> Vec<u8> {
    let mut set_value = Vec::new();
    for child in children {
        set_value.extend_from_slice(child);
    }
    let set = tlv(&[0x31], &set_value);
    tlv(&[0x6E], &set)
}

fn minimal_aa_request() -> IssuanceRequest {
    let mut request = IssuanceRequest::default();
    request.evidence.get_or_insert_default().aa_signature = Some(vec![0xAA_u8; 16].into());
    request
}

#[test]
fn aa_requires_challenge_proof_when_signature_present() {
    let request = minimal_aa_request();
    let result = verify_active_authentication(&request, Some(&[0x6F, 0x01, 0x00]), None);
    assert!(matches!(
        result,
        Err(PassportValidationError::ActiveAuthentication(
            ErrorReason::MissingData
        ))
    ));
}

#[test]
fn aa_bounds_nonce_and_signature_before_verification() {
    for (nonce, signature, auth_data, evidence) in [
        (vec![1; 7], vec![1; 16], None, None),
        (vec![1; 9], vec![1; 16], None, None),
        (vec![1; 4096], vec![1; 16], None, None),
        (vec![1; 8], vec![1; 1025], None, None),
        (vec![1; 8], vec![1; 16], Some(vec![1; 4096]), None),
        (vec![1; 8], vec![1; 16], None, Some(vec![1; 1025])),
    ] {
        let mut request = minimal_aa_request();
        request.challenge_proof = ActiveAuthenticationProof {
            challenge_nonce: nonce.into(),
            challenge_signature: signature.into(),
            signature_alg: "ES256".into(),
        }
        .into();
        request.evidence.get_or_insert_default().auth_data = auth_data.map(Into::into);
        request.evidence.get_or_insert_default().aa_signature = evidence.map(Into::into);
        assert!(matches!(
            verify_active_authentication(&request, Some(&[0x6f, 1, 0]), None),
            Err(PassportValidationError::ActiveAuthentication(
                ErrorReason::InvalidLength
            ))
        ));
    }
}

#[test]
fn aa_rejects_auth_data_that_differs_from_challenge_nonce() {
    let mut request = minimal_aa_request();
    request.challenge_proof = ActiveAuthenticationProof {
        challenge_nonce: [0x01_u8; 8].to_vec().into(),
        challenge_signature: [0xBB_u8; 16].to_vec().into(),
        signature_alg: "ES256".into(),
    }
    .into();
    request.evidence.get_or_insert_default().auth_data = Some([0x02_u8; 8].to_vec().into());

    let result = verify_active_authentication(&request, Some(&[0x6F, 0x01, 0x00]), None);
    assert!(matches!(
        result,
        Err(PassportValidationError::ActiveAuthentication(
            ErrorReason::IntegrityVerificationFailed
        ))
    ));
}

#[test]
fn aa_rejects_mismatched_signature_sources() {
    let mut request = minimal_aa_request();
    request.challenge_proof = ActiveAuthenticationProof {
        challenge_nonce: [0x01_u8; 8].to_vec().into(),
        challenge_signature: [0xBB_u8; 16].to_vec().into(),
        signature_alg: "ES256".into(),
    }
    .into();
    request.evidence.get_or_insert_default().aa_signature = Some([0xAA_u8; 16].to_vec().into());

    let result = verify_active_authentication(&request, Some(&[0x6F, 0x01, 0x00]), None);
    assert!(matches!(
        result,
        Err(PassportValidationError::ActiveAuthentication(
            ErrorReason::IntegrityVerificationFailed
        ))
    ));
}

#[test]
fn verifies_rsa_iso9796_sha1_signature() -> Result<(), PassportValidationError> {
    let rsa = Rsa::generate(1024).map_err(|_| {
        x509_proc(
            crate::errors::ValidationContext::ValidatorFullTestGenerateRsaKey,
            ErrorReason::CryptoOperationFailed,
        )
    })?;
    let n = rsa.n().to_owned().map_err(|_| {
        x509_proc(
            crate::errors::ValidationContext::ValidatorFullTestCopyRsaModulusComponent,
            ErrorReason::CryptoOperationFailed,
        )
    })?;
    let e = rsa.e().to_owned().map_err(|_| {
        x509_proc(
            crate::errors::ValidationContext::ValidatorFullTestCopyRsaExponentComponent,
            ErrorReason::CryptoOperationFailed,
        )
    })?;
    let public = Rsa::from_public_components(n, e).map_err(|_| {
        x509_proc(
            crate::errors::ValidationContext::ValidatorFullTestBuildRsaPublicKey,
            ErrorReason::CryptoOperationFailed,
        )
    })?;
    let pkey_public = PKey::from_rsa(public).map_err(|_| {
        x509_proc(
            crate::errors::ValidationContext::ValidatorFullTestConvertPublicKeyToPkey,
            ErrorReason::CryptoOperationFailed,
        )
    })?;

    let challenge = [0x01_u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let message = vec![0xAB_u8; 106];
    let block = build_iso9796_sha1_block(128, &message, &challenge);
    assert_eq!(block.len(), 128);

    let mut signature = vec![0_u8; 128];
    let sig_len = rsa
        .private_encrypt(&block, &mut signature, Padding::NONE)
        .map_err(|_| {
            x509_proc(
                crate::errors::ValidationContext::ValidatorFullTestPrivateEncryptSignature,
                ErrorReason::CryptoOperationFailed,
            )
        })?;
    signature.truncate(sig_len);

    verify_rsa_iso9796_2_signature(&pkey_public, &signature, &challenge, "RS_ISO9796_2_SHA1")?;
    Ok(())
}

#[test]
fn rejects_rsa_iso9796_sha1_signature_with_wrong_nonce() -> Result<(), PassportValidationError> {
    let rsa = Rsa::generate(1024).map_err(|_| {
        x509_proc(
            crate::errors::ValidationContext::ValidatorFullTestGenerateRsaKey,
            ErrorReason::CryptoOperationFailed,
        )
    })?;
    let n = rsa.n().to_owned().map_err(|_| {
        x509_proc(
            crate::errors::ValidationContext::ValidatorFullTestCopyRsaModulusComponent,
            ErrorReason::CryptoOperationFailed,
        )
    })?;
    let e = rsa.e().to_owned().map_err(|_| {
        x509_proc(
            crate::errors::ValidationContext::ValidatorFullTestCopyRsaExponentComponent,
            ErrorReason::CryptoOperationFailed,
        )
    })?;
    let public = Rsa::from_public_components(n, e).map_err(|_| {
        x509_proc(
            crate::errors::ValidationContext::ValidatorFullTestBuildRsaPublicKey,
            ErrorReason::CryptoOperationFailed,
        )
    })?;
    let pkey_public = PKey::from_rsa(public).map_err(|_| {
        x509_proc(
            crate::errors::ValidationContext::ValidatorFullTestConvertPublicKeyToPkey,
            ErrorReason::CryptoOperationFailed,
        )
    })?;

    let challenge = [0x01_u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let message = vec![0xCD_u8; 106];
    let block = build_iso9796_sha1_block(128, &message, &challenge);

    let mut signature = vec![0_u8; 128];
    let sig_len = rsa
        .private_encrypt(&block, &mut signature, Padding::NONE)
        .map_err(|_| {
            x509_proc(
                crate::errors::ValidationContext::ValidatorFullTestPrivateEncryptSignature,
                ErrorReason::CryptoOperationFailed,
            )
        })?;
    signature.truncate(sig_len);

    let wrong_challenge = [0x99_u8; 8];
    let result = verify_rsa_iso9796_2_signature(
        &pkey_public,
        &signature,
        &wrong_challenge,
        "RS_ISO9796_2_SHA1",
    );
    assert!(result.is_err());
    Ok(())
}

#[test]
fn dg14_policy_rejects_weak_3des_suite() {
    let weak_pace = build_security_info_sequence(
        // id-PACE-ECDH-GM-3DES-CBC-CBC
        "0.4.0.127.0.7.2.2.4.2.1",
        &integer_tlv(2),
        Some(&integer_tlv(12)),
    );
    let dg14 = build_dg14(&[weak_pace]);
    let result = enforce_dg14_strong_crypto_policy(&dg14);
    assert!(matches!(
        result,
        Err(PassportValidationError::DataGroupValidation {
            group: crate::errors::DataGroupId::Dg14,
            source: crate::errors::DataGroupValidationError::InvalidContent(
                crate::errors::ValidationContext::Dg14ContainsWeak3desBasedSecurityInfoSuite
            )
        })
    ));
}

#[path = "test_primitive_binding.rs"]
mod primitive_binding;

fn verify_active_authentication(
    request: &IssuanceRequest,
    dg15: Option<&[u8]>,
    dg14: Option<&[u8]>,
) -> Result<bool, PassportValidationError> {
    verify_active_authentication_input(
        request,
        crate::read_issuance_evidence::require_evidence(request)?,
        dg15,
        dg14,
    )
}
