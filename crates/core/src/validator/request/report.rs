// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::models::FaceImageInfo;
/// Personal and document attributes projected from parsed DG1/DG11 evidence.
/// Parsing alone does not establish issuer trust or the document holder's
/// presence, and this value does not assign a credential subject or holder.
#[derive(Clone, Default, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct DerivedPassportIdentity {
    pub document_type: Option<String>,
    pub document_sub_type: Option<String>,
    pub document_number: Option<String>,
    pub issuing_authority: Option<String>,
    pub document_expiry_date: Option<String>,
    pub date_of_birth: Option<String>,
    /// Legacy application projection of the ICAO sex data element.
    pub gender: Option<String>,
    pub nationality: Option<String>,
    /// Primary component of the LDS holder name; this is not a global surname rule.
    pub last_name: Option<String>,
    /// Secondary components of the LDS holder name, with fillers normalized.
    pub first_name: Option<String>,
    pub passport_mrz: Option<String>,
    pub place_of_birth: Option<String>,
    pub residence_address: Option<String>,
    pub phone_number: Option<String>,
    pub personal_number: Option<String>,
}

#[derive(Clone, Default, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct RequestValidationReport {
    pub claim_count: usize,
    pub has_dg15: bool,
    pub has_aa_proof: bool,
    pub active_authentication_supported: bool,
    pub pace_supported: bool,
    pub chip_authentication_supported: bool,
    pub lds_version: String,
    pub unicode_version: String,
    pub data_groups_present: Vec<String>,
    pub sod_signed_data_length: usize,
    pub dg1_mrz_length: usize,
    pub dg2_biometric_payload_length: usize,
    pub dg2_face_image_info: FaceImageInfo,
    pub dg11_payload_length: Option<usize>,
    pub dg12_payload_length: Option<usize>,
    pub dg14_payload_length: Option<usize>,
    pub dg15_public_key_container_length: Option<usize>,
    pub derived_identity: DerivedPassportIdentity,
    pub trust_anchor_count: Option<usize>,
    #[zeroize(skip)]
    pub anti_clone_policy: AntiClonePolicyMatrix,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AntiClonePolicyPath {
    Dg15AndDg14,
    Dg15Only,
    Dg14Only,
    Neither,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AntiClonePolicyMatrix {
    pub path: AntiClonePolicyPath,
    pub do_dg15: bool,
    pub do_dg14: bool,
    pub dg14_is_lower_confidence: bool,
    pub fail_high_assurance_issuance: bool,
}

impl Default for AntiClonePolicyMatrix {
    fn default() -> Self {
        Self {
            path: AntiClonePolicyPath::Neither,
            do_dg15: false,
            do_dg14: false,
            dg14_is_lower_confidence: false,
            fail_high_assurance_issuance: true,
        }
    }
}

#[must_use]
pub fn determine_anti_clone_policy(
    active_authentication_supported: bool,
    chip_authentication_supported: bool,
) -> AntiClonePolicyMatrix {
    // Issuance verifies a server-bound DG15 challenge. DG14
    // capability describes the document without establishing chip liveness.
    match (
        active_authentication_supported,
        chip_authentication_supported,
    ) {
        (true, true) => AntiClonePolicyMatrix {
            path: AntiClonePolicyPath::Dg15AndDg14,
            do_dg15: true,
            do_dg14: false,
            dg14_is_lower_confidence: false,
            fail_high_assurance_issuance: false,
        },
        (true, false) => AntiClonePolicyMatrix {
            path: AntiClonePolicyPath::Dg15Only,
            do_dg15: true,
            do_dg14: false,
            dg14_is_lower_confidence: false,
            fail_high_assurance_issuance: false,
        },
        (false, true) => AntiClonePolicyMatrix {
            path: AntiClonePolicyPath::Dg14Only,
            do_dg15: false,
            do_dg14: false,
            dg14_is_lower_confidence: false,
            fail_high_assurance_issuance: true,
        },
        (false, false) => AntiClonePolicyMatrix::default(),
    }
}
