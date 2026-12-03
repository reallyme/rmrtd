// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "cbor/adapt_claim_input.rs"]
mod input;
#[path = "cbor/parse_claims.rs"]
mod parse;
#[path = "cbor/encode_preimage.rs"]
mod preimage;
#[path = "cbor/check_safety.rs"]
mod safety;
pub use parse::parse_claims_cbor;
#[path = "cbor/validate.rs"]
mod validation;
use crate::errors::{ErrorReason, PassportValidationError};
use crate::models::{ParsedClaimValue, PassportClaims};
use buffa::Enumeration;
use input::ClaimInputView;
pub(crate) use preimage::encode_claims_map;
use preimage::encode_fingerprint;
use rmrtd_crypto::primitives::sha256;
use rmrtd_proto::{ClaimDerivations, ClaimInput, ClaimRecord, ClaimTag, FingerprintRecord};
use time::Date;
use validation::{is_age_at_least, validate_input};
use zeroize::Zeroize;

const MAX_CBOR_NESTING_DEPTH: usize = 12;
const MAX_CBOR_ELEMENTS_PER_CONTAINER: usize = 64;
const MAX_CBOR_PAYLOAD_BYTES: usize = 256 * 1024;

#[derive(Clone)]
pub struct ClaimsCborArtifacts {
    pub claims_cbor: Vec<u8>,
    pub claims_cbor_sha256: [u8; 32],
    pub fingerprint_cbor: Vec<u8>,
    pub fingerprint_cbor_sha256: [u8; 32],
    pub claims: PassportClaims,
}

impl Drop for ClaimsCborArtifacts {
    fn drop(&mut self) {
        self.claims_cbor.zeroize();
        self.claims_cbor_sha256.zeroize();
        self.fingerprint_cbor.zeroize();
        self.fingerprint_cbor_sha256.zeroize();

        for claim in self.claims.values_mut() {
            claim.zeroize();
        }
        self.claims.clear();
    }
}

/// Encode the application claims and fingerprint preimages from the versioned contract.
pub fn build_proto_claims_cbor_at(
    input: &ClaimInput,
    today: Date,
) -> Result<ClaimsCborArtifacts, PassportValidationError> {
    encode_claims(&input.into(), today).map(|(_, artifacts)| artifacts)
}

/// Build the protobuf claim record and its claim and fingerprint digest preimages.
pub fn build_proto_claims_record_at(
    input: ClaimInput,
    today: Date,
) -> Result<(ClaimRecord, ClaimsCborArtifacts), PassportValidationError> {
    let (derivations, artifacts) = encode_claims(&(&input).into(), today)?;
    let record = ClaimRecord {
        input: input.into(),
        derivations: derivations.into(),
    };
    Ok((record, artifacts))
}

fn encode_claims(
    input: &ClaimInputView<'_>,
    today: Date,
) -> Result<(ClaimDerivations, ClaimsCborArtifacts), PassportValidationError> {
    let dob = validate_input(input)?;
    let fingerprint = FingerprintRecord {
        chip_id: input.pass_chip_id.to_vec().into(),
        dg1_hash: input.pass_dg1_hash.to_vec().into(),
        dg2_hash: input.pass_dg2_hash.to_vec().into(),
        dg11_hash: input.pass_dg11_hash.to_vec().into(),
        dg12_hash: input.pass_dg12_hash.to_vec().into(),
        doc_composite_hash: input.pass_doc_composite_hash.to_vec().into(),
        sod_signature_valid: input.pass_sod_signature_valid,
    };
    let mut fingerprint_cbor = encode_fingerprint(fingerprint)?;
    let fingerprint_digest = sha256(&fingerprint_cbor);
    let mut derivations = ClaimDerivations {
        over_13: is_age_at_least(dob, today, 13),
        over_15: is_age_at_least(dob, today, 15),
        over_16: is_age_at_least(dob, today, 16),
        over_17: is_age_at_least(dob, today, 17),
        over_18: is_age_at_least(dob, today, 18),
        over_21: is_age_at_least(dob, today, 21),
        claims_digest: Default::default(),
        fingerprint_digest: fingerprint_digest.as_bytes().to_vec().into(),
    };

    let mut claims = PassportClaims::new();
    let mut insert = |tag, value| {
        claims.insert(claim_key(tag)?, value);
        Ok::<_, PassportValidationError>(())
    };
    insert(
        ClaimTag::FullName,
        ParsedClaimValue::Text(input.id_full_name.to_owned()),
    )?;
    insert(
        ClaimTag::GivenName,
        ParsedClaimValue::Text(input.id_given_name.to_owned()),
    )?;
    insert(
        ClaimTag::FamilyName,
        ParsedClaimValue::Text(input.id_family_name.to_owned()),
    )?;
    insert(
        ClaimTag::DateOfBirth,
        ParsedClaimValue::Text(input.id_date_of_birth.to_owned()),
    )?;
    insert(
        ClaimTag::Sex,
        ParsedClaimValue::Text(input.id_sex.to_owned()),
    )?;
    insert(
        ClaimTag::Nationality,
        ParsedClaimValue::Text(input.id_nationality.to_owned()),
    )?;
    insert(
        ClaimTag::IssuingState,
        ParsedClaimValue::Text(input.id_issuing_state.to_owned()),
    )?;
    insert(
        ClaimTag::PlaceOfBirth,
        input
            .id_place_of_birth
            .map(str::to_owned)
            .map(ParsedClaimValue::Text)
            .unwrap_or(ParsedClaimValue::Null),
    )?;
    insert(
        ClaimTag::DocumentType,
        ParsedClaimValue::Text(input.id_document_type.to_owned()),
    )?;
    insert(
        ClaimTag::DocumentNumber,
        ParsedClaimValue::Text(input.id_document_number.to_owned()),
    )?;
    insert(
        ClaimTag::DateOfIssue,
        ParsedClaimValue::Text(input.id_date_of_issue.to_owned()),
    )?;
    insert(
        ClaimTag::DateOfExpiry,
        ParsedClaimValue::Text(input.id_date_of_expiry.to_owned()),
    )?;
    insert(
        ClaimTag::Over13,
        ParsedClaimValue::Bool(derivations.over_13),
    )?;
    insert(
        ClaimTag::Over15,
        ParsedClaimValue::Bool(derivations.over_15),
    )?;
    insert(
        ClaimTag::Over16,
        ParsedClaimValue::Bool(derivations.over_16),
    )?;
    insert(
        ClaimTag::Over17,
        ParsedClaimValue::Bool(derivations.over_17),
    )?;
    insert(
        ClaimTag::Over18,
        ParsedClaimValue::Bool(derivations.over_18),
    )?;
    insert(
        ClaimTag::Over21,
        ParsedClaimValue::Bool(derivations.over_21),
    )?;
    insert(
        ClaimTag::ChipId,
        ParsedClaimValue::Bytes(input.pass_chip_id.to_vec()),
    )?;
    insert(
        ClaimTag::Dg1Hash,
        ParsedClaimValue::Bytes(input.pass_dg1_hash.to_vec()),
    )?;
    insert(
        ClaimTag::Dg2Hash,
        ParsedClaimValue::Bytes(input.pass_dg2_hash.to_vec()),
    )?;
    insert(
        ClaimTag::Dg11Hash,
        ParsedClaimValue::Bytes(input.pass_dg11_hash.to_vec()),
    )?;
    insert(
        ClaimTag::Dg12Hash,
        ParsedClaimValue::Bytes(input.pass_dg12_hash.to_vec()),
    )?;
    insert(
        ClaimTag::DocCompositeHash,
        ParsedClaimValue::Bytes(input.pass_doc_composite_hash.to_vec()),
    )?;
    insert(
        ClaimTag::SodSignatureValid,
        ParsedClaimValue::Bool(input.pass_sod_signature_valid),
    )?;
    insert(
        ClaimTag::DocNumberHash,
        ParsedClaimValue::Bytes(input.pass_doc_number_hash.to_vec()),
    )?;
    insert(
        ClaimTag::FingerprintDigest,
        ParsedClaimValue::Bytes(derivations.fingerprint_digest.as_slice().to_vec()),
    )?;
    insert(
        ClaimTag::PhotoUrl,
        ParsedClaimValue::Text(input.photo_url.to_owned()),
    )?;
    insert(
        ClaimTag::PhotoEncAlg,
        ParsedClaimValue::Text(input.photo_enc_alg.to_owned()),
    )?;
    insert(
        ClaimTag::PhotoEncKeyRef,
        ParsedClaimValue::Text(input.photo_enc_key_ref.to_owned()),
    )?;
    insert(
        ClaimTag::PhotoDigest,
        ParsedClaimValue::Bytes(input.photo_digest.to_vec()),
    )?;
    insert(
        ClaimTag::PhotoMime,
        ParsedClaimValue::Text(input.photo_mime.to_owned()),
    )?;
    insert(
        ClaimTag::PhotoCipherDigest,
        ParsedClaimValue::Bytes(input.photo_cipher_digest.to_vec()),
    )?;

    let digest_key = claim_key(ClaimTag::ClaimsDigest)?;
    let preimage = encode_claims_map(&claims, Some(digest_key))?;
    derivations.claims_digest = sha256(&preimage).as_bytes().to_vec().into();
    claims.insert(
        digest_key,
        ParsedClaimValue::Bytes(derivations.claims_digest.as_slice().to_vec()),
    );

    let mut claims_cbor = encode_claims_map(&claims, None)?;
    let claims_cbor_sha256 = sha256(&claims_cbor).into_bytes();

    Ok((
        derivations,
        ClaimsCborArtifacts {
            claims_cbor: std::mem::take(&mut *claims_cbor),
            claims_cbor_sha256,
            fingerprint_cbor: std::mem::take(&mut *fingerprint_cbor),
            fingerprint_cbor_sha256: fingerprint_digest.into_bytes(),
            claims,
        },
    ))
}

pub(crate) fn claim_key(tag: ClaimTag) -> Result<u16, PassportValidationError> {
    u16::try_from(tag.to_i32())
        .map_err(|_| PassportValidationError::CborEncode(ErrorReason::InvalidInput))
}

impl zeroize::ZeroizeOnDrop for ClaimsCborArtifacts {}
impl std::fmt::Debug for ClaimsCborArtifacts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClaimsCborArtifacts([REDACTED])")
    }
}
