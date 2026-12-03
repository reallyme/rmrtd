// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_proto::ClaimInput;

pub(super) struct ClaimInputView<'a> {
    pub(super) id_full_name: &'a str,
    pub(super) id_given_name: &'a str,
    pub(super) id_family_name: &'a str,
    pub(super) id_date_of_birth: &'a str,
    pub(super) id_sex: &'a str,
    pub(super) id_nationality: &'a str,
    pub(super) id_issuing_state: &'a str,
    pub(super) id_place_of_birth: Option<&'a str>,
    pub(super) id_document_type: &'a str,
    pub(super) id_document_number: &'a str,
    pub(super) id_date_of_issue: &'a str,
    pub(super) id_date_of_expiry: &'a str,
    pub(super) pass_chip_id: &'a [u8],
    pub(super) pass_dg1_hash: &'a [u8],
    pub(super) pass_dg2_hash: &'a [u8],
    pub(super) pass_dg11_hash: &'a [u8],
    pub(super) pass_dg12_hash: &'a [u8],
    pub(super) pass_doc_composite_hash: &'a [u8],
    pub(super) pass_doc_number_hash: &'a [u8],
    pub(super) pass_sod_signature_valid: bool,
    pub(super) photo_url: &'a str,
    pub(super) photo_enc_alg: &'a str,
    pub(super) photo_enc_key_ref: &'a str,
    pub(super) photo_digest: &'a [u8],
    pub(super) photo_cipher_digest: &'a [u8],
    pub(super) photo_mime: &'a str,
}

impl<'a> From<&'a ClaimInput> for ClaimInputView<'a> {
    fn from(input: &'a ClaimInput) -> Self {
        Self {
            id_full_name: input.id_full_name.as_str(),
            id_given_name: input.id_given_name.as_str(),
            id_family_name: input.id_family_name.as_str(),
            id_date_of_birth: input.id_date_of_birth.as_str(),
            id_sex: input.id_sex.as_str(),
            id_nationality: input.id_nationality.as_str(),
            id_issuing_state: input.id_issuing_state.as_str(),
            id_place_of_birth: input.id_place_of_birth.as_deref(),
            id_document_type: input.id_document_type.as_str(),
            id_document_number: input.id_document_number.as_str(),
            id_date_of_issue: input.id_date_of_issue.as_str(),
            id_date_of_expiry: input.id_date_of_expiry.as_str(),
            pass_chip_id: &input.pass_chip_id,
            pass_dg1_hash: &input.pass_dg1_hash,
            pass_dg2_hash: &input.pass_dg2_hash,
            pass_dg11_hash: &input.pass_dg11_hash,
            pass_dg12_hash: &input.pass_dg12_hash,
            pass_doc_composite_hash: &input.pass_doc_composite_hash,
            pass_doc_number_hash: &input.pass_doc_number_hash,
            pass_sod_signature_valid: input.pass_sod_signature_valid,
            photo_url: input.photo_url.as_str(),
            photo_enc_alg: input.photo_enc_alg.as_str(),
            photo_enc_key_ref: input.photo_enc_key_ref.as_str(),
            photo_digest: &input.photo_digest,
            photo_cipher_digest: &input.photo_cipher_digest,
            photo_mime: input.photo_mime.as_str(),
        }
    }
}
