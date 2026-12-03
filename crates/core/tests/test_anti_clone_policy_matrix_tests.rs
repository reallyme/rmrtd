// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::{
    AntiClonePolicyPath, determine_anti_clone_policy,
    validate_high_assurance_anti_clone_requirements,
};
use rmrtd_proto::{ActiveAuthenticationProof, ChipAuthenticationProof, IssuanceRequest};

#[test]
fn policy_matrix_maps_dg15_and_dg14_to_both() {
    let policy = determine_anti_clone_policy(true, true);
    assert_eq!(policy.path, AntiClonePolicyPath::Dg15AndDg14);
    assert!(policy.do_dg15);
    assert!(!policy.do_dg14);
    assert!(!policy.dg14_is_lower_confidence);
    assert!(!policy.fail_high_assurance_issuance);
}

#[test]
fn policy_matrix_maps_dg15_only() {
    let policy = determine_anti_clone_policy(true, false);
    assert_eq!(policy.path, AntiClonePolicyPath::Dg15Only);
    assert!(policy.do_dg15);
    assert!(!policy.do_dg14);
    assert!(!policy.fail_high_assurance_issuance);
}

#[test]
fn policy_matrix_rejects_dg14_only_for_high_assurance() {
    let policy = determine_anti_clone_policy(false, true);
    assert_eq!(policy.path, AntiClonePolicyPath::Dg14Only);
    assert!(!policy.do_dg15);
    assert!(!policy.do_dg14);
    assert!(!policy.dg14_is_lower_confidence);
    assert!(policy.fail_high_assurance_issuance);
}

#[test]
fn policy_matrix_maps_neither_to_high_assurance_failure() {
    let policy = determine_anti_clone_policy(false, false);
    assert_eq!(policy.path, AntiClonePolicyPath::Neither);
    assert!(policy.fail_high_assurance_issuance);
}

#[test]
fn high_assurance_requirements_reject_when_neither_supported() {
    let request = IssuanceRequest::default();
    let policy = determine_anti_clone_policy(false, false);
    let result = validate_high_assurance_anti_clone_requirements(&request, policy);
    assert!(result.is_err());
}

#[test]
fn high_assurance_requirements_for_both_accept_dg15_proof() {
    let mut request = IssuanceRequest::default();
    let policy = determine_anti_clone_policy(true, true);
    assert!(validate_high_assurance_anti_clone_requirements(&request, policy).is_err());
    request.challenge_proof = ActiveAuthenticationProof {
        challenge_nonce: vec![0; 8].into(),
        challenge_signature: vec![0; 8].into(),
        signature_alg: "ES256".into(),
    }
    .into();
    assert!(validate_high_assurance_anti_clone_requirements(&request, policy).is_ok());
}

#[test]
fn high_assurance_requirements_accept_dg15_only_with_challenge_proof() {
    let mut request = IssuanceRequest::default();
    request.challenge_proof = ActiveAuthenticationProof {
        challenge_nonce: vec![0; 8].into(),
        challenge_signature: vec![0; 8].into(),
        signature_alg: "ES256".into(),
    }
    .into();

    let policy = determine_anti_clone_policy(true, false);
    let result = validate_high_assurance_anti_clone_requirements(&request, policy);
    assert!(result.is_ok());
}

#[test]
fn high_assurance_requirements_reject_unverified_ca_proof() {
    let mut request = IssuanceRequest::default();
    request.evidence.get_or_insert_default().ca_proof = ChipAuthenticationProof {
        challenge_nonce: vec![0; 8].into(),
        nonce_mac: vec![0; 8].into(),
        mac_alg: "AES-CMAC".into(),
        security_info_oid: None,
    }
    .into();

    let policy = determine_anti_clone_policy(false, true);
    let result = validate_high_assurance_anti_clone_requirements(&request, policy);
    assert!(matches!(
        result,
        Err(rmrtd_core::PassportValidationError::Validation(
            rmrtd_core::errors::ErrorReason::UnsupportedOperation
        ))
    ));
}
