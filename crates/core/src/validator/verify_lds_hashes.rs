// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::SensitiveBytes;
use crate::dg::com::{ComValidation, validate_com};
use crate::dg::com_version::{LdsVersion, UnicodeVersion};
use crate::dg::hash::{DataGroupHash, compare_data_group_hash, compute_data_group_digest_for_oid};
use crate::dg::lds_inventory::{DataGroupSet, EvidenceCoverage};
use crate::errors::{
    DataGroupId, DataGroupValidationError, ErrorReason, LdsErrorReason, PassportValidationError,
};
use rmrtd_proto::PassportEvidence;
use std::collections::BTreeMap;
type DgHashMap = BTreeMap<u8, SensitiveBytes>;
type ParsedSecurityObject = (String, DgHashMap, Option<(LdsVersion, UnicodeVersion)>);

/// Inspect the signed-content structure; this does not verify signature or issuer trust.
pub fn sod_data_group_inventory(der: &[u8]) -> Result<DataGroupSet, PassportValidationError> {
    let (_, hashes, _) = parse_lds_security_object(der)?;
    DataGroupSet::from_numbers(hashes.keys().copied()).map_err(|reason| com_error(reason.into()))
}

pub(super) fn verify_request_data_group_hashes(
    evidence: &PassportEvidence,
    lds_security_object_der: &[u8],
    provided_data_groups: &[(u8, &[u8])],
) -> Result<Vec<DataGroupHash>, PassportValidationError> {
    let bytes = evidence
        .com
        .as_deref()
        .ok_or(PassportValidationError::MissingField(
            crate::errors::ValidationContext::NfcEvidenceCom,
        ))?;
    let com = validate_com(bytes).map_err(com_error)?;
    verify_sod_data_group_hashes(&com, lds_security_object_der, provided_data_groups)
}

fn com_error(source: DataGroupValidationError) -> PassportValidationError {
    PassportValidationError::DataGroupValidation {
        group: DataGroupId::Com,
        source,
    }
}

pub(super) fn verify_sod_data_group_hashes(
    com: &ComValidation,
    lds_security_object_der: &[u8],
    provided_data_groups: &[(u8, &[u8])],
) -> Result<Vec<DataGroupHash>, PassportValidationError> {
    let (oid, expected_by_dg, versions) = parse_lds_security_object(lds_security_object_der)?;
    let inventory = DataGroupSet::from_numbers(expected_by_dg.keys().copied())
        .map_err(|reason| com_error(reason.into()))?;
    let provided = DataGroupSet::from_numbers(provided_data_groups.iter().map(|(id, _)| *id))
        .map_err(|reason| com_error(reason.into()))?;
    com.inventory()
        .validate_evidence(inventory, provided, EvidenceCoverage::ProvidedSubset)
        .map_err(|reason| com_error(reason.into()))?;
    if let Some((lds, unicode)) = versions
        && (lds != com.version() || unicode != com.unicode_version())
    {
        return Err(com_error(LdsErrorReason::VersionMismatch.into()));
    }
    let mut comparisons = Vec::with_capacity(provided_data_groups.len());

    for (dg_number, dg_bytes) in provided_data_groups {
        let expected = expected_by_dg
            .get(dg_number)
            .ok_or(PassportValidationError::SodMissingDataGroupHash(*dg_number))?;
        let actual = compute_data_group_digest_for_oid(&oid, dg_bytes)?;
        let comparison =
            compare_data_group_hash(format!("DG{dg_number}"), expected.as_slice(), &actual);

        if !comparison.is_match {
            return Err(PassportValidationError::SodDataGroupHashMismatch {
                dg_number: *dg_number,
            });
        }

        comparisons.push(comparison);
    }

    Ok(comparisons)
}

fn parse_lds_security_object(der: &[u8]) -> Result<ParsedSecurityObject, PassportValidationError> {
    let view = crate::sod::lds::LdsSecurityObjectView::parse(der)
        .map_err(|_| PassportValidationError::LdsSecurityObjectParse(ErrorReason::ParseFailed))?;
    let mut hashes = DgHashMap::new();
    for entry in view.hashes() {
        hashes.insert(
            entry.number(),
            crate::sod::signed_data::owned::copy(entry.digest())?,
        );
    }
    Ok((view.algorithm().oid().into(), hashes, view.versions()))
}

#[cfg(test)]
#[path = "test_lds_hashes_tests.rs"]
mod tests;
