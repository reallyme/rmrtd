// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_proto::ClaimInput;

pub(super) fn build_claim_input(photo_digest: Vec<u8>) -> ClaimInput {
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
        pass_chip_id: vec![1; 32].into(),
        pass_dg1_hash: vec![2; 32].into(),
        pass_dg2_hash: vec![3; 32].into(),
        pass_dg11_hash: vec![4; 32].into(),
        pass_dg12_hash: vec![5; 32].into(),
        pass_doc_composite_hash: vec![6; 32].into(),
        pass_doc_number_hash: vec![7; 32].into(),
        pass_sod_signature_valid: true,
        photo_url: "https://example.com/blob/dg2/abc".into(),
        photo_enc_alg: "AES-256-GCM".into(),
        photo_enc_key_ref: "kref_123".into(),
        photo_digest: photo_digest.into(),
        photo_cipher_digest: vec![9; 32].into(),
        photo_mime: "image/jpeg".into(),
    }
}
