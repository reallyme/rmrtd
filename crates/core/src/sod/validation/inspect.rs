// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{SOD_TAG, SodTrustPrecheck, SodValidation};
use crate::errors::{DataGroupValidationError, PassportValidationError};
use crate::memory::{MAX_SOD_LEN, SensitiveBytes};
use crate::parsing::ber_tlv::{parse_tlv_exact, validate_nested_tlv_der_strict};
use crate::sod::signed_data::{CmsPolicy, HostCmsCrypto, SignedData};
use crate::sod::trust_store::CscaTrustStore;
const MAX_SOD_NESTING_DEPTH: usize = 16;
fn ensure_max_len_data_group(
    field: crate::errors::ValidationContext,
    value_len: usize,
    maximum: usize,
) -> Result<(), DataGroupValidationError> {
    if value_len > maximum {
        return Err(DataGroupValidationError::LengthAboveMaximum {
            field,
            maximum,
            actual: value_len,
        });
    }
    Ok(())
}
pub fn validate_sod(bytes: &[u8]) -> Result<SodValidation, DataGroupValidationError> {
    ensure_max_len_data_group(
        crate::errors::ValidationContext::SodRaw,
        bytes.len(),
        MAX_SOD_LEN,
    )?;
    validate_nested_tlv_der_strict(bytes, MAX_SOD_NESTING_DEPTH)?;
    let root = parse_tlv_exact(bytes)?;
    if root.tag != SOD_TAG {
        return Err(DataGroupValidationError::UnexpectedTag {
            expected: SOD_TAG,
            actual: root.tag,
        });
    }

    if root.value.is_empty() {
        return Err(DataGroupValidationError::LengthBelowMinimum {
            field: crate::errors::ValidationContext::SodSignedDataContainer,
            minimum: 1,
            actual: 0,
        });
    }
    ensure_max_len_data_group(
        crate::errors::ValidationContext::SodSignedDataContainer,
        root.value.len(),
        MAX_SOD_LEN,
    )?;

    Ok(SodValidation {
        signed_data_length: root.value.len(),
    })
}

pub fn validate_sod_with_trust_precheck(
    bytes: &[u8],
    trust_store: &CscaTrustStore,
) -> Result<SodTrustPrecheck, DataGroupValidationError> {
    if trust_store.is_empty() {
        return Err(DataGroupValidationError::SodTrustPrecheck(
            crate::errors::ValidationContext::TrustStoreIsEmpty,
        ));
    }
    let structural = validate_sod(bytes)?;
    // A precheck is structural only. It never asserts a trusted signature.
    SignedData::parse_sod(bytes).map_err(|_| {
        DataGroupValidationError::SodTrustPrecheck(
            crate::errors::ValidationContext::CmsSigneddataOidMissingInSodPayload,
        )
    })?;
    Ok(SodTrustPrecheck {
        signed_data_length: structural.signed_data_length,
        trust_anchor_count: trust_store.len(),
    })
}
pub fn extract_sod_signer_certificate_der(
    raw: &[u8],
) -> Result<SensitiveBytes, PassportValidationError> {
    let owner = SignedData::parse_sod(raw)?;
    Ok(crate::sod::signed_data::owned::copy(
        owner.view()?.signer_certificate(),
    )?)
}
/// Compatibility reading profile, including explicitly supported historical
/// algorithms. This establishes signature integrity only, without issuer trust
/// or revocation. Use SignedDataView::authenticate for an authenticated receipt.
pub fn verify_sod_signed_attributes_and_extract_content(
    raw: &[u8],
) -> Result<SensitiveBytes, PassportValidationError> {
    let owner = SignedData::parse_sod(raw)?;
    let verified = owner
        .view()?
        .verify_signature(&HostCmsCrypto, CmsPolicy::allow_older_sod_profiles())?;
    crate::sod::lds::LdsSecurityObjectView::parse(verified.content())?;
    Ok(crate::sod::signed_data::owned::copy(verified.content())?)
}
