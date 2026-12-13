// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::{
    ChallengeKind, ChallengePolicy, PassportValidationError, invalidate_challenge,
    issue_server_challenge, mark_challenge_consumed, verify_request_challenge_binding,
};
use rmrtd_proto::{ActiveAuthenticationProof, ClaimInput, IssuanceRequest, PassportEvidence};
use rmrtd_proto_codec::build_issuance_from_claims;
use time::macros::date;
use time::{SignedDuration, UtcDateTime};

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
    let sod = [0x77_u8, 0x03, 0x01, 0x02, 0x03];
    let dg1 = [0x61_u8, 0x06, 0x5F, 0x1F, 0x03, b'A', b'B', b'C'];
    let dg2 = [
        0x75_u8, 0x1B, 0x7F, 0x61, 0x18, 0x02, 0x01, 0x01, 0x7F, 0x60, 0x12, 0xA1, 0x01, 0x00,
        0x5F, 0x2E, 0x0C, 0x46, 0x41, 0x43, 0x00, 0x01, 0x02, 0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10,
    ];

    PassportEvidence {
        com: Some(com.to_vec().into()),
        card_access: None,
        sod: sod.to_vec().into(),
        dg1: dg1.to_vec().into(),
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

fn build_request_for_challenge(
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
fn issues_aa_nonce_and_rejects_legacy_ca_proof_issuance() -> Result<(), PassportValidationError> {
    let now = UtcDateTime::now();
    let aa = issue_server_challenge(
        "session-aa",
        ChallengeKind::ActiveAuthentication,
        ChallengePolicy::default(),
        now,
    )?;
    assert_eq!(aa.nonce().len(), 8);
    let ca = issue_server_challenge(
        "session-ca",
        ChallengeKind::ChipAuthentication,
        ChallengePolicy::default(),
        now,
    );
    assert!(matches!(
        ca,
        Err(rmrtd_core::PassportValidationError::ChallengeVerification(
            rmrtd_core::errors::ErrorReason::UnsupportedOperation
        ))
    ));

    Ok(())
}

#[test]
fn validates_and_consumes_challenge_once() -> Result<(), PassportValidationError> {
    let now = UtcDateTime::now();
    let mut challenge = issue_server_challenge(
        "session-1",
        ChallengeKind::ActiveAuthentication,
        ChallengePolicy::default(),
        now,
    )?;
    let request = build_request_for_challenge("session-1", challenge.nonce().as_slice())?;

    verify_request_challenge_binding(&request, &challenge, now)?;
    mark_challenge_consumed(&mut challenge, now)?;

    let replay = verify_request_challenge_binding(&request, &challenge, now);
    assert!(matches!(
        replay,
        Err(PassportValidationError::ChallengeReplay { .. })
    ));
    Ok(())
}

#[test]
fn rejects_expired_challenge() -> Result<(), PassportValidationError> {
    let now = UtcDateTime::now();
    let challenge = issue_server_challenge(
        "session-exp",
        ChallengeKind::ActiveAuthentication,
        ChallengePolicy {
            ttl: SignedDuration::seconds(1),
        },
        now,
    )?;
    let request = build_request_for_challenge("session-exp", challenge.nonce().as_slice())?;
    let result =
        verify_request_challenge_binding(&request, &challenge, now + SignedDuration::seconds(5));
    assert!(matches!(
        result,
        Err(PassportValidationError::ChallengeExpired { .. })
    ));
    Ok(())
}

#[test]
fn rejects_session_mismatch() -> Result<(), PassportValidationError> {
    let now = UtcDateTime::now();
    let challenge = issue_server_challenge(
        "session-a",
        ChallengeKind::ActiveAuthentication,
        ChallengePolicy::default(),
        now,
    )?;
    let request = build_request_for_challenge("session-b", challenge.nonce().as_slice())?;
    let result = verify_request_challenge_binding(&request, &challenge, now);
    assert!(matches!(
        result,
        Err(PassportValidationError::ChallengeSessionMismatch { .. })
    ));
    Ok(())
}

#[test]
fn rejects_nonce_mismatch() -> Result<(), PassportValidationError> {
    let now = UtcDateTime::now();
    let challenge = issue_server_challenge(
        "session-x",
        ChallengeKind::ActiveAuthentication,
        ChallengePolicy::default(),
        now,
    )?;
    let wrong_nonce = [0xAA_u8; 8];
    let request = build_request_for_challenge("session-x", &wrong_nonce)?;
    let result = verify_request_challenge_binding(&request, &challenge, now);
    assert!(matches!(
        result,
        Err(PassportValidationError::ChallengeVerification(_))
    ));
    Ok(())
}

#[test]
fn invalidated_challenge_rejects_reuse() -> Result<(), PassportValidationError> {
    let now = UtcDateTime::now();
    let mut challenge = issue_server_challenge(
        "session-terminal",
        ChallengeKind::ActiveAuthentication,
        ChallengePolicy::default(),
        now,
    )?;
    let request = build_request_for_challenge("session-terminal", challenge.nonce().as_slice())?;

    invalidate_challenge(&mut challenge, now);

    let result = verify_request_challenge_binding(&request, &challenge, now);
    assert!(matches!(
        result,
        Err(PassportValidationError::ChallengeReplay { .. })
    ));
    Ok(())
}

#[test]
fn challenge_rejects_clock_rollback_and_exact_expiry() -> Result<(), PassportValidationError> {
    let now = UtcDateTime::UNIX_EPOCH + SignedDuration::milliseconds(875);
    let ttl = SignedDuration::milliseconds(250);
    let mut challenge = issue_server_challenge(
        "time-boundary",
        ChallengeKind::ActiveAuthentication,
        ChallengePolicy { ttl },
        now,
    )?;
    let tick = SignedDuration::nanoseconds(1);
    let expiry = now + ttl;
    assert_eq!(challenge.expires_at(), expiry);
    let request = build_request_for_challenge("time-boundary", challenge.nonce().as_slice())?;
    assert!(matches!(
        verify_request_challenge_binding(&request, &challenge, now - tick),
        Err(PassportValidationError::ChallengeVerification(
            rmrtd_core::errors::ErrorReason::InvalidInput
        ))
    ));
    assert!(matches!(
        mark_challenge_consumed(&mut challenge, now - tick),
        Err(PassportValidationError::ChallengeVerification(
            rmrtd_core::errors::ErrorReason::InvalidInput
        ))
    ));
    verify_request_challenge_binding(&request, &challenge, now)?;
    verify_request_challenge_binding(&request, &challenge, expiry - tick)?;
    assert!(matches!(
        verify_request_challenge_binding(&request, &challenge, expiry),
        Err(PassportValidationError::ChallengeExpired { expired_at, now })
            if expired_at == expiry && now == expiry
    ));
    assert!(matches!(
        mark_challenge_consumed(&mut challenge, expiry),
        Err(PassportValidationError::ChallengeExpired { .. })
    ));
    assert!(challenge.consumed_at().is_none());
    mark_challenge_consumed(&mut challenge, expiry - tick)?;
    assert_eq!(challenge.consumed_at(), Some(expiry - tick));
    Ok(())
}

#[test]
fn challenge_requires_a_positive_lifetime() {
    for ttl in [SignedDuration::ZERO, SignedDuration::nanoseconds(-1)] {
        let result = issue_server_challenge(
            "time-boundary",
            ChallengeKind::ActiveAuthentication,
            ChallengePolicy { ttl },
            UtcDateTime::UNIX_EPOCH,
        );
        assert!(matches!(
            result,
            Err(PassportValidationError::ChallengeVerification(
                rmrtd_core::errors::ErrorReason::InvalidInput
            ))
        ));
    }
}
