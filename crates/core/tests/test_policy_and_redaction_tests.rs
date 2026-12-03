// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::PassportValidationError;
use rmrtd_proto::{ActiveAuthenticationProof, IssuanceRequest, PassportEvidence};
use std::fs;
use std::path::{Path, PathBuf};

#[test]
fn workspace_source_disallows_dbg_macro() -> Result<(), PassportValidationError> {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");
    let mut offending: Vec<PathBuf> = Vec::new();
    collect_dbg_macro_usages(workspace_root.as_path(), &mut offending)?;

    if offending.is_empty() {
        return Ok(());
    }

    let _locations = offending
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect::<Vec<String>>()
        .join(", ");
    Err(PassportValidationError::Validation(
        rmrtd_core::errors::ErrorReason::InvalidInput,
    ))
}

#[test]
fn sensitive_debug_output_is_redacted() {
    let mut claim_input = rmrtd_proto::ClaimInput::default();
    claim_input.id_full_name = "ALICE SECRET".into();
    claim_input.id_document_number = "X1234567".into();
    claim_input.photo_enc_key_ref = "kref_secret".into();

    let claim_input_debug = format!("{claim_input:?}");
    assert!(!claim_input_debug.contains("ALICE SECRET"));
    assert!(!claim_input_debug.contains("X1234567"));
    assert!(claim_input_debug.contains("REDACTED"));

    let request = IssuanceRequest {
        session_id: "session-secret".into(),
        credential_type: Default::default(),
        subject_public_key: b"pk-secret".to_vec().into(),
        claims_cbor: b"claims-secret".to_vec().into(),
        claims_cbor_sha256: b"claims-hash".to_vec().into(),
        fingerprint_cbor_sha256: b"fp-hash".to_vec().into(),
        evidence: {
            let mut evidence = PassportEvidence::default();
            evidence.sod = b"secret_sod".to_vec().into();
            evidence.into()
        },
        challenge_proof: ActiveAuthenticationProof {
            challenge_nonce: b"nonce-secret".to_vec().into(),
            challenge_signature: b"sig-secret".to_vec().into(),
            signature_alg: "ES256".into(),
        }
        .into(),
    };

    let debug_text = format!("{request:?}");
    assert!(!debug_text.contains("ALICE SECRET"));
    assert!(!debug_text.contains("X1234567"));
    assert!(!debug_text.contains("secret_sod"));
    assert!(!debug_text.contains("sig-secret"));
    assert!(!debug_text.contains("fp-hash"));
    assert!(!debug_text.contains("claims-hash"));
    assert!(!debug_text.contains("session-secret"));
    assert!(debug_text.contains("REDACTED"));
}

fn collect_dbg_macro_usages(
    path: &Path,
    offending: &mut Vec<PathBuf>,
) -> Result<(), PassportValidationError> {
    if path.file_name().and_then(|v| v.to_str()) == Some("target") {
        return Ok(());
    }

    let entries = fs::read_dir(path).map_err(|_| PassportValidationError::InvalidField {
        field: rmrtd_core::errors::ValidationContext::PolicyScan,
        reason: rmrtd_core::errors::ErrorReason::InvalidInput,
    })?;

    for entry in entries {
        let entry = entry.map_err(|_| PassportValidationError::InvalidField {
            field: rmrtd_core::errors::ValidationContext::PolicyScan,
            reason: rmrtd_core::errors::ErrorReason::InvalidInput,
        })?;
        let entry_path = entry.path();
        if entry_path.is_dir() {
            collect_dbg_macro_usages(entry_path.as_path(), offending)?;
            continue;
        }

        if entry_path.extension().and_then(|v| v.to_str()) != Some("rs") {
            continue;
        }

        let content = fs::read_to_string(entry_path.as_path()).map_err(|_| {
            PassportValidationError::InvalidField {
                field: rmrtd_core::errors::ValidationContext::PolicyScan,
                reason: rmrtd_core::errors::ErrorReason::InvalidInput,
            }
        })?;
        let forbidden = concat!("dbg", "!(");
        if content.contains(forbidden) {
            offending.push(entry_path);
        }
    }

    Ok(())
}
