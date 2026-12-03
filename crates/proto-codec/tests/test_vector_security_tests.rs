// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::challenge::{
    issue_server_challenge_with_rng, mark_challenge_consumed, verify_request_challenge_binding,
};
use rmrtd_core::dg::dg1;
use rmrtd_core::sod::trust_store::CscaTrustStore;
use rmrtd_core::sod::validation::validate_sod_with_trust_precheck;
use rmrtd_core::{
    ChallengeKind, ChallengePolicy, DataGroupValidationError, PassportValidationError,
    verify_rsa_iso9796_2_signature_with_public_key_pem,
};
use rmrtd_proto::{ActiveAuthenticationProof, ClaimInput, IssuanceRequest, PassportEvidence};
use rmrtd_proto_codec::build_issuance_from_claims;
use std::fs;
use std::path::PathBuf;
use time::macros::date;
use time::{SignedDuration, UtcDateTime};

fn vectors_root() -> Result<PathBuf, PassportValidationError> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("vectors");
    if !root.exists() {
        return Err(PassportValidationError::InvalidField {
            field: rmrtd_core::errors::ValidationContext::TestVectorsRoot,
            reason: rmrtd_core::errors::ErrorReason::InvalidInput,
        });
    }
    Ok(root)
}

fn load_hex_vector(relative: &str) -> Result<Vec<u8>, PassportValidationError> {
    let path = vectors_root()?.join(relative);
    let raw = fs::read_to_string(&path).map_err(|_err| PassportValidationError::InvalidField {
        field: rmrtd_core::errors::ValidationContext::TestVectorRead,
        reason: rmrtd_core::errors::ErrorReason::InvalidInput,
    })?;
    let compact: String = raw.chars().filter(|ch| !ch.is_whitespace()).collect();
    hex::decode(&compact).map_err(|_err| PassportValidationError::InvalidField {
        field: rmrtd_core::errors::ValidationContext::TestVectorHexDecode,
        reason: rmrtd_core::errors::ErrorReason::InvalidInput,
    })
}

fn load_bytes_vector(relative: &str) -> Result<Vec<u8>, PassportValidationError> {
    let path = vectors_root()?.join(relative);
    fs::read(&path).map_err(|_err| PassportValidationError::InvalidField {
        field: rmrtd_core::errors::ValidationContext::TestVectorRead,
        reason: rmrtd_core::errors::ErrorReason::InvalidInput,
    })
}

fn sample_input() -> ClaimInput {
    ClaimInput {
        id_full_name: "JOHN DOE".into(),
        id_given_name: "JOHN".into(),
        id_family_name: "DOE".into(),
        id_date_of_birth: "1990-01-02".into(),
        id_sex: "M".into(),
        id_nationality: "USA".into(),
        id_issuing_state: "USA".into(),
        id_place_of_birth: Some("NEW YORK".into()),
        id_document_type: "P".into(),
        id_document_number: "123456789".into(),
        id_date_of_issue: "2020-01-02".into(),
        id_date_of_expiry: "2030-01-01".into(),
        pass_chip_id: vec![1_u8; 32].into(),
        pass_dg1_hash: vec![2_u8; 32].into(),
        pass_dg2_hash: vec![3_u8; 32].into(),
        pass_dg11_hash: vec![4_u8; 32].into(),
        pass_dg12_hash: vec![5_u8; 32].into(),
        pass_doc_composite_hash: vec![6_u8; 32].into(),
        pass_doc_number_hash: vec![7_u8; 32].into(),
        pass_sod_signature_valid: true,
        photo_url: "https://example.com/blob/dg2/abc".into(),
        photo_enc_alg: "AES-256-GCM".into(),
        photo_enc_key_ref: "kref_123".into(),
        photo_digest: vec![8_u8; 32].into(),
        photo_cipher_digest: vec![9_u8; 32].into(),
        photo_mime: "image/jpeg".into(),
    }
}

fn sample_evidence() -> PassportEvidence {
    let com = [
        0x60_u8, 0x19, 0x5F, 0x01, 0x04, b'0', b'1', b'0', b'7', 0x5F, 0x36, 0x06, b'0', b'6',
        b'0', b'0', b'0', b'0', 0x5C, 0x03, 0x61, 0x75, 0x77,
    ];
    let sod = [0x77_u8, 0x05, 0x30, 0x03, 0x02, 0x01, 0x01];
    let dg1 = sample_valid_dg1();
    let dg2 = [
        0x75_u8, 0x1B, 0x7F, 0x61, 0x18, 0x02, 0x01, 0x01, 0x7F, 0x60, 0x12, 0xA1, 0x01, 0x00,
        0x5F, 0x2E, 0x0C, 0x46, 0x41, 0x43, 0x00, 0x01, 0x02, 0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10,
    ];

    PassportEvidence {
        com: Some(com.to_vec().into()),
        card_access: None,
        sod: sod.to_vec().into(),
        dg1: dg1.into(),
        dg2: dg2.to_vec().into(),
        dg11: None,
        dg12: None,
        dg14: None,
        dg15: None,
        aa_signature: None,
        auth_data: None,
        ca_proof: Default::default(),
    }
}

fn sample_valid_dg1() -> Vec<u8> {
    let mut mrz = vec![b'<'; 88];
    mrz[0..2].copy_from_slice(b"P<");
    mrz[2..5].copy_from_slice(b"UTO");
    mrz[5..44].copy_from_slice(b"ERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<");
    mrz[44..53].copy_from_slice(b"L898902C3");
    mrz[53] = b'6';
    mrz[54..57].copy_from_slice(b"UTO");
    mrz[57..63].copy_from_slice(b"740812");
    mrz[63] = b'2';
    mrz[64] = b'F';
    mrz[65..71].copy_from_slice(b"120415");
    mrz[71] = b'9';
    mrz[72..86].copy_from_slice(b"ZE184226B<<<<<");
    mrz[86] = b'1';
    mrz[87] = b'0';

    let mut dg1 = vec![0x61_u8, 0x5B, 0x5F, 0x1F, 0x58];
    dg1.extend_from_slice(&mrz);
    dg1
}

fn build_request_with_nonce(
    session_id: &str,
    nonce: &[u8],
) -> Result<IssuanceRequest, PassportValidationError> {
    let (request, _) = build_issuance_from_claims(
        session_id,
        "PassportNFCCredentialV1",
        &[0x02_u8; 33],
        &sample_input(),
        sample_evidence(),
        Some(ActiveAuthenticationProof {
            challenge_nonce: nonce.to_vec().into(),
            challenge_signature: [0x22_u8; 64].to_vec().into(),
            signature_alg: "ES256".into(),
        }),
        date!(2026 - 07 - 03),
    )?;
    Ok(request)
}

#[test]
fn oid_substring_alone_does_not_pass_cms_precheck() -> Result<(), PassportValidationError> {
    let raw = load_hex_vector("positive/sod_signed_data_oid.hex")?;
    let store = CscaTrustStore::load_from_pem_bytes(include_bytes!(
        "../../core/tests/fixtures/test_cert.pem"
    ))?;
    assert!(matches!(
        validate_sod_with_trust_precheck(&raw, &store),
        Err(DataGroupValidationError::SodTrustPrecheck(
            rmrtd_core::errors::ValidationContext::CmsSigneddataOidMissingInSodPayload
        ))
    ));
    let valid = include_bytes!("../../../vectors/active_authentication/sod_rsa.der");
    let report = validate_sod_with_trust_precheck(valid, &store).map_err(|source| {
        PassportValidationError::DataGroupValidation {
            group: rmrtd_core::DataGroupId::Sod,
            source,
        }
    })?;
    assert_eq!(report.signed_data_length, 0x086b);
    assert_eq!(report.trust_anchor_count, store.len());
    Ok(())
}

#[test]
fn vector_negative_sod_missing_signed_data_oid_fails_with_typed_error()
-> Result<(), PassportValidationError> {
    let sod_bytes = load_hex_vector("negative/sod_missing_signed_data_oid.hex")?;
    let store = CscaTrustStore::load_from_pem_bytes(include_bytes!(
        "../../core/tests/fixtures/test_cert.pem"
    ))?;
    let result = validate_sod_with_trust_precheck(&sod_bytes, &store);
    assert!(matches!(
        result,
        Err(DataGroupValidationError::SodTrustPrecheck(
            rmrtd_core::errors::ValidationContext::CmsSigneddataOidMissingInSodPayload
        ))
    ));
    Ok(())
}

#[test]
fn vector_positive_challenge_nonce_and_replay_rejection() -> Result<(), PassportValidationError> {
    let now = UtcDateTime::now();
    let nonce = load_hex_vector("positive/aa_nonce_8.hex")?;
    let mut challenge = issue_server_challenge_with_rng(
        "session-vector",
        ChallengeKind::ActiveAuthentication,
        ChallengePolicy::default(),
        now,
        &mut FixtureRng(&nonce),
    )?;

    let request = build_request_with_nonce("session-vector", &nonce)?;
    verify_request_challenge_binding(&request, &challenge, now)?;
    mark_challenge_consumed(&mut challenge, now)?;

    let replay =
        verify_request_challenge_binding(&request, &challenge, now + SignedDuration::seconds(1));
    assert!(matches!(
        replay,
        Err(PassportValidationError::ChallengeReplay { .. })
    ));
    Ok(())
}

#[test]
fn vector_negative_aa_nonce_wrong_length_rejected() -> Result<(), PassportValidationError> {
    let now = UtcDateTime::now();
    let good_nonce = load_hex_vector("positive/aa_nonce_8.hex")?;
    let bad_nonce = load_hex_vector("negative/aa_nonce_7.hex")?;

    let challenge = issue_server_challenge_with_rng(
        "session-nonce-len",
        ChallengeKind::ActiveAuthentication,
        ChallengePolicy::default(),
        now,
        &mut FixtureRng(&good_nonce),
    )?;

    let request = build_request_with_nonce("session-nonce-len", &bad_nonce)?;
    let result = verify_request_challenge_binding(&request, &challenge, now);
    assert!(matches!(
        result,
        Err(PassportValidationError::ChallengeVerification(_))
    ));
    Ok(())
}

#[test]
fn vector_sanity_dg1_vector_still_valid() -> Result<(), PassportValidationError> {
    let bytes = sample_valid_dg1();
    let report = dg1::validate_dg1(&bytes).map_err(|source| {
        PassportValidationError::DataGroupValidation {
            group: rmrtd_core::DataGroupId::Dg1,
            source,
        }
    })?;
    assert_eq!(report.mrz_length(), 88);
    Ok(())
}

#[test]
fn ca_challenge_rejects_client_key_proofs() {
    let result = issue_server_challenge_with_rng(
        "session-ca",
        ChallengeKind::ChipAuthentication,
        ChallengePolicy::default(),
        UtcDateTime::now(),
        &mut FixtureRng(&[1; 32]),
    );
    assert!(matches!(
        result,
        Err(PassportValidationError::ChallengeVerification(
            rmrtd_core::errors::ErrorReason::UnsupportedOperation
        ))
    ));
}

#[test]
fn vector_positive_rsa_iso9796_signature_verifies() -> Result<(), PassportValidationError> {
    let public_key_pem = load_bytes_vector("positive/aa_iso9796_rsa_public.pem")?;
    let nonce = load_hex_vector("positive/aa_iso9796_nonce.hex")?;
    let signature = load_hex_vector("positive/aa_iso9796_signature.hex")?;

    verify_rsa_iso9796_2_signature_with_public_key_pem(
        &public_key_pem,
        &signature,
        &nonce,
        "RS_ISO9796_2_SHA1",
    )?;
    Ok(())
}

#[test]
fn vector_negative_rsa_iso9796_signature_rejected() -> Result<(), PassportValidationError> {
    let public_key_pem = load_bytes_vector("positive/aa_iso9796_rsa_public.pem")?;
    let nonce = load_hex_vector("positive/aa_iso9796_nonce.hex")?;
    let bad_signature = load_hex_vector("negative/aa_iso9796_signature_bad.hex")?;

    let result = verify_rsa_iso9796_2_signature_with_public_key_pem(
        &public_key_pem,
        &bad_signature,
        &nonce,
        "RS_ISO9796_2_SHA1",
    );
    assert!(matches!(
        result,
        Err(PassportValidationError::ActiveAuthentication(_))
    ));
    Ok(())
}

struct FixtureRng<'a>(&'a [u8]);
impl rmrtd_crypto::random::SecureRandom for FixtureRng<'_> {
    fn fill_secure(
        &mut self,
        output: &mut [u8],
        _purpose: rmrtd_crypto::random::RngOutputKind,
    ) -> Result<(), rmrtd_crypto::random::CryptoError> {
        output.fill(0);
        if output.len() == self.0.len() {
            output.copy_from_slice(self.0);
        }
        Ok(())
    }
}
