// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use buffa::Message;
use codec_proto::guarded::SecretBytes;
use rmrtd_core::{
    ChallengeKind, ChallengePolicy, CscaTrustStore, PassportValidationError, ServerChallenge,
    build_proto_claims_cbor_at, issue_server_challenge_with_rng, parse_claims_cbor,
    validate_request_against_claims,
};
use rmrtd_crypto::random::{CryptoError, RngOutputKind, SecureRandom};
use rmrtd_proto::{
    ActiveAuthenticationProof, ChipAuthenticationProof, ClaimInput, IssuanceErrorReason as Reason,
    IssuanceOutcome, IssuanceRequest, IssuanceValidationResult,
};
use rmrtd_proto_codec::{
    IssuanceCodecError, IssuanceEncoding, build_issuance_from_claims, encode_issuance_request,
    encode_issuance_result, verify_issuance,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use time::{Date, Month, UtcDateTime};
use zeroize::ZeroizeOnDrop;

#[path = "../../core/tests/fixtures/issuance/build_claim_input.rs"]
mod issuance_fixture;

const REQUEST_BYTES: &[u8] = include_bytes!("../../core/tests/fixtures/issuance/request.binpb");
const CLAIMS: &[u8] = include_bytes!("../../core/tests/fixtures/issuance/claims.cbor");
const FINGERPRINT: &[u8] = include_bytes!("../../core/tests/fixtures/issuance/fingerprint.cbor");
const SESSION_ID: &str = "synthetic-issuance-wire";
const NOW: i64 = 1_783_036_800;
// EF.COM lists the same DGs as the independently signed SOD fixture.
const COM_FOR_SIGNED_FIXTURE: &[u8] =
    b"\x60\x15\x5f\x01\x04\x30\x31\x30\x37\x5f\x36\x06\x30\x36\x30\x30\x30\x30\x5c\x03\x61\x75\x6f";
const ENCODINGS: [IssuanceEncoding; 2] = [IssuanceEncoding::Protobuf, IssuanceEncoding::ProtoJson];

#[derive(Debug, Error)]
enum TestError {
    #[error("invalid synthetic test data")]
    Fixture,
    #[error(transparent)]
    Codec(#[from] IssuanceCodecError),
    #[error(transparent)]
    Passport(#[from] PassportValidationError),
}

#[test]
fn protobuf_and_generated_json_preserve_frozen_passport_evidence() -> Result<(), TestError> {
    let expected = fixture_request()?;
    let claims = parse_claims_cbor(CLAIMS)?;
    let expected_report = validate_request_against_claims(&expected, &claims)?;
    let evidence = expected.evidence.as_option().ok_or(TestError::Fixture)?;
    let claim_input =
        issuance_fixture::build_claim_input(Sha256::digest(evidence.dg2.as_slice()).to_vec());
    let date = Date::from_calendar_date(2026, Month::July, 3).map_err(|_| TestError::Fixture)?;
    let (wire, artifacts) = build_issuance_from_claims(
        SESSION_ID,
        expected.credential_type.as_str(),
        &[2; 33],
        &claim_input,
        evidence.clone(),
        None,
        date,
    )?;
    assert_eq!(artifacts.claims_cbor.as_slice(), CLAIMS);
    assert_eq!(artifacts.fingerprint_cbor.as_slice(), FINGERPRINT);
    for encoding in ENCODINGS {
        let bytes = encode_issuance_request(encoding, &wire)?;
        let decoded: IssuanceRequest = match encoding {
            IssuanceEncoding::Protobuf => codec_proto::decode_protobuf(&bytes),
            IssuanceEncoding::ProtoJson => codec_proto::decode_json(&bytes),
        }
        .map_err(|_| TestError::Fixture)?;
        assert_eq!(decoded, expected);
        let report = validate_request_against_claims(&decoded, &claims)?;
        assert_eq!(report.claim_count, expected_report.claim_count);
        assert_eq!(
            report.data_groups_present,
            expected_report.data_groups_present
        );
        assert_eq!(report.anti_clone_policy, expected_report.anti_clone_policy);
    }
    Ok(())
}

#[test]
fn generated_json_preserves_optional_bytes_and_rejects_invalid_base64() -> Result<(), TestError> {
    let mut request = fixture_request()?;
    let evidence = request.evidence.get_or_insert_default();
    evidence.dg14 = Some(SecretBytes::from(Vec::new()));
    evidence.ca_proof = ChipAuthenticationProof {
        challenge_nonce: vec![251, 255].into(),
        nonce_mac: vec![0].into(),
        mac_alg: "AES-CMAC".into(),
        security_info_oid: Some("0.4.0.127.0.7.2.2.3.2.2".into()),
    }
    .into();
    let bytes = encode_issuance_request(IssuanceEncoding::ProtoJson, &request)?;
    let restored: IssuanceRequest =
        codec_proto::decode_json(&bytes).map_err(|_| TestError::Fixture)?;
    assert_eq!(restored, request);
    let evidence = restored.evidence.as_option().ok_or(TestError::Fixture)?;
    assert_eq!(evidence.dg14.as_deref(), Some([].as_slice()));
    assert!(evidence.dg12.is_none());
    assert!(codec_proto::decode_json::<IssuanceRequest>(br#"{"evidence":{"dg2":"!"}}"#).is_err());
    fn erases<T: ZeroizeOnDrop>() {}
    erases::<IssuanceRequest>();
    let diagnostic = format!("{request:?}");
    assert!(diagnostic.contains("REDACTED"));
    assert!(!diagnostic.contains(SESSION_ID));
    Ok(())
}

#[test]
fn both_transports_verify_the_signed_document_and_return_identical_binary_results()
-> Result<(), TestError> {
    let (request, store, rng, now) = signed_request()?;
    for encoding in ENCODINGS {
        let mut challenge = challenge(SESSION_ID, rng, now)?;
        let input = encode_issuance_request(encoding, &request)?;
        let result = verify_issuance(encoding, &input, &store, &mut challenge, || now);
        let output = encode_issuance_result(&result)?;
        assert_eq!(output.as_slice(), [0x0a, 2, 8, 1]);
        let decoded =
            IssuanceValidationResult::decode_from_slice(&output).map_err(|_| TestError::Fixture)?;
        assert!(
            matches!(decoded.outcome.as_ref(), Some(IssuanceOutcome::Verified(report)) if report.active_authentication_verified)
        );
        assert_eq!(challenge.consumed_at(), Some(now));
        let replay = verify_issuance(encoding, &input, &store, &mut challenge, || now);
        assert_error(&replay, Reason::ChallengeReplayed);
    }
    Ok(())
}

#[test]
fn both_transports_reject_client_ca_proof_even_with_valid_aa() -> Result<(), TestError> {
    let (mut request, store, rng, now) = signed_request()?;
    for proof in [
        ChipAuthenticationProof::default(),
        ChipAuthenticationProof {
            challenge_nonce: vec![0x24; 8].into(),
            nonce_mac: vec![0x42; 8].into(),
            mac_alg: "AES-CMAC".into(),
            security_info_oid: None,
        },
    ] {
        request.evidence.get_or_insert_default().ca_proof = proof.into();
        for encoding in ENCODINGS {
            let input = encode_issuance_request(encoding, &request)?;
            let mut challenge = challenge(SESSION_ID, rng, now)?;
            let response = verify_issuance(encoding, &input, &store, &mut challenge, || now);
            assert_error(&response, Reason::Unsupported);
        }
    }
    Ok(())
}

#[test]
fn both_transports_report_missing_evidence_and_reject_wrong_or_expired_challenges()
-> Result<(), TestError> {
    let (request, store, rng, now) = signed_request()?;
    let mut missing = request.clone();
    missing.evidence.get_or_insert_default().com = None;
    let mut malformed_claims = request.clone();
    malformed_claims.claims_cbor = vec![0xff].into();
    let mut mismatched_digest = request.clone();
    let digest_byte = mismatched_digest
        .claims_cbor_sha256
        .as_mut_slice()
        .first_mut()
        .ok_or(TestError::Fixture)?;
    *digest_byte ^= 1;
    for encoding in ENCODINGS {
        for (candidate, session_id, reason, number) in [
            (&missing, SESSION_ID, Reason::MissingEvidence, 3),
            (&request, "wrong-session", Reason::ChallengeMismatch, 9),
            (&malformed_claims, SESSION_ID, Reason::InvalidEvidence, 4),
            (&mismatched_digest, SESSION_ID, Reason::IntegrityFailure, 5),
        ] {
            let input = encode_issuance_request(encoding, candidate)?;
            let mut challenge = challenge(session_id, rng, now)?;
            let response = verify_issuance(encoding, &input, &store, &mut challenge, || now);
            assert_error(&response, reason);
            assert_eq!(
                encode_issuance_result(&response)?.as_slice(),
                [0x10, number]
            );
            assert_eq!(challenge.consumed_at(), Some(now));
        }
        let input = encode_issuance_request(encoding, &request)?;
        let mut challenge = challenge(SESSION_ID, rng, now)?;
        let expires = challenge.expires_at();
        let response = verify_issuance(encoding, &input, &store, &mut challenge, || expires);
        assert_error(&response, Reason::ChallengeExpired);
    }
    Ok(())
}

#[test]
fn both_transports_reject_rehashed_identity_claims_that_disagree_with_signed_dg1()
-> Result<(), TestError> {
    let (request, store, rng, now) = signed_request()?;
    let mutations: [fn(&mut ClaimInput); 7] = [
        |claims| claims.id_full_name = "ANNA MARIA OTHER".into(),
        |claims| claims.id_given_name = "OTHER".into(),
        |claims| claims.id_family_name = "OTHER".into(),
        |claims| claims.id_date_of_birth = "1974-08-13".into(),
        |claims| claims.id_date_of_birth = "1874-08-12".into(),
        |claims| claims.id_date_of_birth = "2074-08-12".into(),
        |claims| claims.id_document_number = "L898902C4".into(),
    ];
    for mutate in mutations {
        let mut forged = request.clone();
        let mut claims = signed_claim_input(&request)?;
        mutate(&mut claims);
        bind_claims(&mut forged, &claims, now.date())?;

        for encoding in ENCODINGS {
            let input = encode_issuance_request(encoding, &forged)?;
            let mut challenge = challenge(SESSION_ID, rng, now)?;
            let response = verify_issuance(encoding, &input, &store, &mut challenge, || now);
            assert_error(&response, Reason::IntegrityFailure);
            assert_eq!(challenge.consumed_at(), Some(now));
        }
    }
    Ok(())
}

#[test]
fn both_transports_require_current_authenticated_revocation_evidence() -> Result<(), TestError> {
    let (request, store, rng, now) = signed_request()?;
    let revoked = include_bytes!("../../core/tests/fixtures/issuance/crl_revoked.der");
    for store in [
        store.clone().with_der_crls([])?,
        store.with_der_crls([revoked.as_slice()])?,
    ] {
        for encoding in ENCODINGS {
            let input = encode_issuance_request(encoding, &request)?;
            let mut challenge = challenge(SESSION_ID, rng, now)?;
            let response = verify_issuance(encoding, &input, &store, &mut challenge, || now);
            assert_error(&response, Reason::TrustFailure);
            assert_eq!(challenge.consumed_at(), Some(now));
        }
    }
    Ok(())
}

#[test]
fn wire_rejects_unknown_fields_duplicates_truncation_and_oversized_requests()
-> Result<(), TestError> {
    let (_, store, rng, now) = signed_request()?;
    let mut challenge = challenge(SESSION_ID, rng, now)?;
    let missing = verify_issuance(
        IssuanceEncoding::ProtoJson,
        b"{}",
        &store,
        &mut challenge,
        || now,
    );
    assert_error(&missing, Reason::MissingEvidence);
    for (kind, raw) in [
        (IssuanceEncoding::Protobuf, &[0x1a, 2, 0][..]),
        (IssuanceEncoding::Protobuf, &[0x48, 1]),
        (
            IssuanceEncoding::ProtoJson,
            br#"{"evidence":{"unknown":true}}"#,
        ),
        (
            IssuanceEncoding::ProtoJson,
            br#"{"sessionId":"x","session_id":"y"}"#,
        ),
        (IssuanceEncoding::ProtoJson, br#"{} {}"#),
        (
            IssuanceEncoding::ProtoJson,
            br#"{"nfc_evidence":{"dg1":"AA"}}"#,
        ),
    ] {
        let result = verify_issuance(kind, raw, &store, &mut challenge, || now);
        assert_error(&result, Reason::MalformedRequest);
    }
    for (kind, limit) in [
        (IssuanceEncoding::Protobuf, 4),
        (IssuanceEncoding::ProtoJson, 6),
    ] {
        let oversized = vec![0_u8; limit * 1024 * 1024 + 1];
        let result = verify_issuance(kind, &oversized, &store, &mut challenge, || now);
        assert_error(&result, Reason::ResourceLimit);
    }
    assert!(challenge.consumed_at().is_none());
    Ok(())
}

fn fixture_request() -> Result<IssuanceRequest, TestError> {
    codec_proto::decode_protobuf(REQUEST_BYTES).map_err(|_| TestError::Fixture)
}

fn assert_error(result: &IssuanceValidationResult, expected: Reason) {
    assert!(
        matches!(result.outcome.as_ref(), Some(IssuanceOutcome::Error(error)) if error.as_known() == Some(expected))
    );
}

#[derive(Clone, Copy)]
struct SyntheticRandom([u8; 8]);

impl SecureRandom for SyntheticRandom {
    fn fill_secure(&mut self, output: &mut [u8], _: RngOutputKind) -> Result<(), CryptoError> {
        if output.len() == self.0.len() {
            output.copy_from_slice(&self.0);
        } else {
            output.fill(0x5a);
        }
        Ok(())
    }
}

fn challenge(
    session: &str,
    mut rng: SyntheticRandom,
    now: UtcDateTime,
) -> Result<ServerChallenge, TestError> {
    Ok(issue_server_challenge_with_rng(
        session,
        ChallengeKind::ActiveAuthentication,
        ChallengePolicy::default(),
        now,
        &mut rng,
    )?)
}

fn signed_request() -> Result<
    (
        IssuanceRequest,
        CscaTrustStore,
        SyntheticRandom,
        UtcDateTime,
    ),
    TestError,
> {
    let corpus: Value = serde_json::from_slice(include_bytes!(
        "../../../vectors/active_authentication/cases.json"
    ))
    .map_err(|_| TestError::Fixture)?;
    let row = corpus["cases"]
        .as_array()
        .and_then(|cases| cases.iter().find(|row| row["id"] == "rsa_2048_sha256_b4"))
        .ok_or(TestError::Fixture)?;
    let field = |name: &str| -> Result<Vec<u8>, TestError> {
        hex::decode(row[name].as_str().ok_or(TestError::Fixture)?).map_err(|_| TestError::Fixture)
    };
    let nonce: [u8; 8] = field("nonce")?.try_into().map_err(|_| TestError::Fixture)?;
    let mut request = fixture_request()?;
    request.challenge_proof = ActiveAuthenticationProof {
        challenge_nonce: nonce.to_vec().into(),
        challenge_signature: field("signature")?.into(),
        signature_alg: "RS_ISO9796_2_SHA256".into(),
    }
    .into();
    let evidence = request.evidence.get_or_insert_default();
    evidence.sod = include_bytes!("../../core/tests/fixtures/issuance/signed_sod.der")
        .to_vec()
        .into();
    evidence.com = Some(SecretBytes::from(COM_FOR_SIGNED_FIXTURE.to_vec()));
    let root = pem::Pem::new(
        "CERTIFICATE",
        include_bytes!("../../core/tests/fixtures/issuance/csca.der").as_slice(),
    );
    let crl = pem::Pem::new(
        "X509 CRL",
        include_bytes!("../../core/tests/fixtures/issuance/crl_good.der").as_slice(),
    );
    let mut bundle = pem::encode(&root);
    bundle.push_str(&pem::encode(&crl));
    let store = CscaTrustStore::load_from_pem_bytes(bundle.as_bytes())?;
    let now = UtcDateTime::from_unix_timestamp(NOW).map_err(|_| TestError::Fixture)?;
    let claims = signed_claim_input(&request)?;
    bind_claims(&mut request, &claims, now.date())?;
    Ok((request, store, SyntheticRandom(nonce), now))
}

fn signed_claim_input(request: &IssuanceRequest) -> Result<ClaimInput, TestError> {
    let evidence = request.evidence.as_option().ok_or(TestError::Fixture)?;
    let mut claims =
        issuance_fixture::build_claim_input(Sha256::digest(evidence.dg2.as_slice()).to_vec());
    claims.id_full_name = "ANNA MARIA ERIKSSON".into();
    claims.id_given_name = "ANNA MARIA".into();
    claims.id_family_name = "ERIKSSON".into();
    claims.id_date_of_birth = "1974-08-12".into();
    claims.id_document_number = "L898902C3".into();
    Ok(claims)
}

fn bind_claims(
    request: &mut IssuanceRequest,
    claims: &ClaimInput,
    today: Date,
) -> Result<(), TestError> {
    let artifacts = build_proto_claims_cbor_at(claims, today)?;
    request.claims_cbor = artifacts.claims_cbor.as_slice().to_vec().into();
    request.claims_cbor_sha256 = artifacts.claims_cbor_sha256.to_vec().into();
    request.fingerprint_cbor_sha256 = artifacts.fingerprint_cbor_sha256.to_vec().into();
    Ok(())
}
