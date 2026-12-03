// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{RevocationPolicy, RevocationPolicyMode, evaluate_dsc_revocation};
use crate::errors::{
    CmsErrorReason, CrlFreshness, PassportValidationError, RevocationIndeterminateReason,
    RevocationStatus, UnixTimeSeconds,
};
use crate::sod::trust_store::CscaTrustStore;
use crate::validator::truststore::crl::{CrlByIssuerIndex, RevokedSerialIndex, crl_entry_from_der};
use crate::validator::truststore::dsc::{DscBySkiIndex, DscEntry, dsc_entry_from_der};
use crate::validator::truststore::store::IcaoTruststore;
use std::collections::BTreeSet;

const AT: i64 = 1_783_036_800;
const ROOT: &[u8] = include_bytes!("../../../../../../vectors/cms/csca.der");
const OTHER_ROOT: &[u8] = include_bytes!("../../../../../../vectors/cms/csca_unrelated.der");
const DSC: &[u8] = include_bytes!("../../../../../../vectors/cms/rsa_dsc.der");
const GOOD: &[u8] = include_bytes!("../../../../../../vectors/cms/crl_good.der");
const REVOKED: &[u8] = include_bytes!("../../../../../../vectors/cms/crl_revoked.der");
const STALE: &[u8] = include_bytes!("../../../../../../vectors/cms/crl_stale.der");
const MISSING_NEXT: &[u8] = include_bytes!("../../../../../../vectors/cms/crl_missing_next.der");

fn policy(mode: RevocationPolicyMode) -> RevocationPolicy {
    RevocationPolicy {
        mode,
        max_crl_age_seconds: 10_000,
        allow_missing_next_update: false,
    }
}

fn store_with(
    root: &[u8],
    crl: Option<&[u8]>,
) -> Result<(IcaoTruststore, DscEntry), PassportValidationError> {
    let dsc = dsc_entry_from_der(DSC)?;
    let csca_trust_store = CscaTrustStore::load_from_pem_bytes(
        pem::encode(&pem::Pem::new("CERTIFICATE", root)).as_bytes(),
    )?;
    let mut store = IcaoTruststore {
        csca_trust_store,
        dsc_by_ski: DscBySkiIndex::default(),
        crl_by_issuer: CrlByIssuerIndex::default(),
        revoked_by_issuer: RevokedSerialIndex::default(),
    };
    if let Some(raw) = crl {
        store
            .crl_by_issuer
            .by_issuer
            .insert(dsc.issuer_hash, crl_entry_from_der(raw)?);
    }
    Ok((store, dsc))
}

#[test]
fn signed_crl_der_controls_status_even_when_the_publication_index_disagrees()
-> Result<(), PassportValidationError> {
    for (raw, expected, index_contains_serial) in [
        (GOOD, RevocationStatus::NotRevoked, true),
        (REVOKED, RevocationStatus::Revoked, false),
    ] {
        let (mut store, mut dsc) = store_with(ROOT, Some(raw))?;
        let mut index = BTreeSet::new();
        if index_contains_serial {
            index.insert(dsc.serial.clone());
        }
        store
            .revoked_by_issuer
            .by_issuer
            .insert(dsc.issuer_hash, index);
        dsc.serial = crate::validator::truststore::serial::serial_bytes_from_raw(&[1])?;
        let (status, reason, crl, freshness) = evaluate_dsc_revocation(
            &store,
            &dsc,
            UnixTimeSeconds::new(AT),
            policy(RevocationPolicyMode::Strict),
        )?;
        assert_eq!(status, expected);
        assert_eq!(reason, None);
        assert!(crl.is_some());
        assert_eq!(freshness, CrlFreshness::Fresh);
    }
    Ok(())
}

#[test]
fn altered_signature_and_same_name_unauthorized_issuer_are_rejected()
-> Result<(), PassportValidationError> {
    let mut forged = GOOD.to_vec();
    if let Some(last) = forged.last_mut() {
        *last ^= 1;
    }
    for (root, raw, expected) in [
        (ROOT, forged.as_slice(), CmsErrorReason::CrlSignature),
        (OTHER_ROOT, GOOD, CmsErrorReason::Trust),
    ] {
        let (store, dsc) = store_with(root, Some(raw))?;
        assert!(matches!(
            evaluate_dsc_revocation(&store, &dsc, UnixTimeSeconds::new(AT), policy(RevocationPolicyMode::Strict)),
            Err(PassportValidationError::SignedSecurityObject(reason)) if reason == expected
        ));
    }
    Ok(())
}

#[test]
fn missing_and_stale_crls_never_establish_good_status() -> Result<(), PassportValidationError> {
    for (raw, expected) in [
        (None, RevocationIndeterminateReason::CrlUnavailable),
        (Some(STALE), RevocationIndeterminateReason::CrlStale),
        (Some(MISSING_NEXT), RevocationIndeterminateReason::CrlStale),
    ] {
        let (store, dsc) = store_with(ROOT, raw)?;
        let (status, reason, _, _) = evaluate_dsc_revocation(
            &store,
            &dsc,
            UnixTimeSeconds::new(AT),
            policy(RevocationPolicyMode::AllowIndeterminate),
        )?;
        assert_eq!(status, RevocationStatus::Indeterminate);
        assert_eq!(reason, Some(expected));
        assert!(
            evaluate_dsc_revocation(
                &store,
                &dsc,
                UnixTimeSeconds::new(AT),
                policy(RevocationPolicyMode::Strict),
            )
            .is_err()
        );
    }
    Ok(())
}

#[test]
fn compatibility_policy_can_allow_a_signed_crl_without_next_update()
-> Result<(), PassportValidationError> {
    let (store, dsc) = store_with(ROOT, Some(MISSING_NEXT))?;
    let (status, _, _, freshness) = evaluate_dsc_revocation(
        &store,
        &dsc,
        UnixTimeSeconds::new(AT),
        RevocationPolicy {
            allow_missing_next_update: true,
            ..policy(RevocationPolicyMode::Strict)
        },
    )?;
    assert_eq!(status, RevocationStatus::NotRevoked);
    assert_eq!(freshness, CrlFreshness::Fresh);
    Ok(())
}
