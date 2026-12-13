// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::{ClaimsCborArtifacts, PassportValidationError, build_proto_claims_cbor_at};
use rmrtd_proto::{ActiveAuthenticationProof, ClaimInput, IssuanceRequest, PassportEvidence};
use time::Date;

/// Build an issuance request from the generated claim and evidence contracts.
///
/// Personal claims describe the document holder. `subject_public_key` is the
/// caller's proposed credential key, separate from the passport's DG15 key.
/// This builder establishes neither key control nor a credential subject/holder
/// relationship; the credential issuer must enforce those bindings.
pub fn build_issuance_from_claims(
    session_id: &str,
    credential_type: &str,
    subject_public_key: &[u8; 33],
    claim_input: &ClaimInput,
    evidence: PassportEvidence,
    challenge_proof: Option<ActiveAuthenticationProof>,
    as_of: Date,
) -> Result<(IssuanceRequest, ClaimsCborArtifacts), PassportValidationError> {
    let claims = build_proto_claims_cbor_at(claim_input, as_of)?;
    let request = IssuanceRequest {
        session_id: session_id.into(),
        credential_type: credential_type.into(),
        subject_public_key: subject_public_key.to_vec().into(),
        claims_cbor: claims.claims_cbor.clone().into(),
        claims_cbor_sha256: claims.claims_cbor_sha256.to_vec().into(),
        fingerprint_cbor_sha256: claims.fingerprint_cbor_sha256.to_vec().into(),
        evidence: evidence.into(),
        challenge_proof: challenge_proof.into(),
    };
    Ok((request, claims))
}
