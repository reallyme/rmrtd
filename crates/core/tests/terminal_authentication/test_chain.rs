// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{TestErrorReason, cases, decoded_chain, hex, policy, today, validate};
use rmrtd_core::terminal_authentication::{
    CvcRights, CvcTrustAnchor, CvcaFileView, TaCryptoProvider, TaErrorReason as R, TaPolicy,
    ValidatedTaChain,
};
use serde::Deserialize;
#[test]
fn portable_provider_verifies_complete_independent_rsa_ec_and_rollover_chains()
-> Result<(), TestErrorReason> {
    for case in cases()? {
        let raw = decoded_chain(&case)?;
        let result = validate(&case, &raw, TaCryptoProvider::Portable);
        if matches!(case.id.as_str(), "ec_sha224" | "ec_sha1") {
            assert!(matches!(result, Err(TestErrorReason::Ta(R::Unsupported))));
            continue;
        }
        let chain = result?;
        assert_eq!(chain.effective_rights().bits(), case.rights, "{}", case.id);
        assert_eq!(
            chain.terminal_algorithm(),
            rmrtd_core::terminal_authentication::TaAlgorithm::from_oid_value(&hex(
                &case.algorithm
            )?)?
        );
        assert!(!chain.terminal_reference()?.is_empty());
    }
    Ok(())
}
#[cfg(feature = "host-crypto")]
#[test]
fn explicit_host_provider_also_covers_sha224_and_small_ec_group_sha1() -> Result<(), TestErrorReason>
{
    for case in cases()? {
        let raw = decoded_chain(&case)?;
        let result = validate(&case, &raw, TaCryptoProvider::Host);
        assert!(result.is_ok(), "{} {:?}", case.id, result.as_ref().err());
        assert_eq!(
            result?.effective_rights().bits(),
            case.rights,
            "{}",
            case.id
        );
    }
    Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EdgeCorpus {
    schema_version: u32,
    cases: Vec<Edge>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Edge {
    id: String,
    root: String,
    chain: Vec<String>,
    reason: String,
    legacy: bool,
}
fn expected(name: &str) -> Result<R, TestErrorReason> {
    match name {
        "Chain" => Ok(R::Chain),
        "Duplicate" => Ok(R::Duplicate),
        "Role" => Ok(R::Role),
        "Authorization" => Ok(R::Authorization),
        "Validity" => Ok(R::Validity),
        "Date" => Ok(R::Date),
        "Reference" => Ok(R::Reference),
        "Profile" => Ok(R::Profile),
        "Domain" => Ok(R::Domain),
        "Algorithm" => Ok(R::Algorithm),
        "Signature" => Ok(R::Signature),
        "PublicKey" => Ok(R::PublicKey),
        "Unsupported" => Ok(R::Unsupported),
        "Structure" => Ok(R::Structure),
        "Policy" => Ok(R::Policy),
        _ => Err(TestErrorReason::Fixture),
    }
}
#[test]
fn independently_signed_malicious_metadata_and_signature_failures_have_typed_reasons()
-> Result<(), TestErrorReason> {
    let corpus: EdgeCorpus = serde_json::from_str(include_str!(
        "../../../../vectors/terminal_authentication/chain_edges.json"
    ))
    .map_err(|_| TestErrorReason::Fixture)?;
    assert_eq!(corpus.schema_version, 1);
    assert_eq!(corpus.cases.len(), 31);
    for case in corpus.cases {
        let selected = if case.legacy {
            TaPolicy::AllowReducedStrength
        } else {
            TaPolicy::ModernEac
        };
        let anchor = CvcTrustAnchor::from_trusted_certificate(
            &hex(&case.root)?,
            selected,
            TaCryptoProvider::Portable,
        )?;
        let raw: Vec<Vec<u8>> = case
            .chain
            .iter()
            .map(|s| hex(s))
            .collect::<Result<_, _>>()?;
        let borrowed: Vec<&[u8]> = raw.iter().map(Vec::as_slice).collect();
        assert_eq!(
            ValidatedTaChain::validate(
                &anchor,
                &borrowed,
                today()?,
                selected,
                TaCryptoProvider::Portable
            )
            .err(),
            Some(expected(&case.reason)?),
            "{}",
            case.id
        );
    }
    Ok(())
}
#[test]
fn effective_authorization_never_widens_a_previous_certificate() -> Result<(), TestErrorReason> {
    for case in cases()?.into_iter().filter(|c| c.id.starts_with("rights_")) {
        let raw = decoded_chain(&case)?;
        let chain = validate(&case, &raw, TaCryptoProvider::Portable)?;
        assert_eq!(chain.effective_rights().bits(), case.rights);
        assert_eq!(
            chain.effective_rights().allows(CvcRights::DG3_AND_DG4),
            case.rights == 3
        );
    }
    Ok(())
}
#[test]
fn country_sequence_profiles_and_legacy_signature_policy_are_explicit()
-> Result<(), TestErrorReason> {
    let all = cases()?;
    let case = all
        .iter()
        .find(|c| c.id == "ec_d12_s3")
        .ok_or(TestErrorReason::Fixture)?;
    assert_eq!(
        CvcTrustAnchor::from_trusted_certificate(
            &hex(&case.root)?,
            TaPolicy::Icao,
            TaCryptoProvider::Portable
        )
        .err(),
        Some(R::Reference)
    );
    let case = all
        .iter()
        .find(|c| c.id == "rsa_2048_s1")
        .ok_or(TestErrorReason::Fixture)?;
    assert_eq!(
        CvcTrustAnchor::from_trusted_certificate(
            &hex(&case.root)?,
            TaPolicy::ModernEac,
            TaCryptoProvider::Portable
        )
        .err(),
        Some(R::Policy)
    );
    Ok(())
}
#[test]
fn ef_cvca_selects_trusted_anchors_without_creating_trust() -> Result<(), TestErrorReason> {
    let all = cases()?;
    let case = all.first().ok_or(TestErrorReason::Fixture)?;
    let anchor = CvcTrustAnchor::from_trusted_certificate(
        &hex(&case.root)?,
        policy(case),
        TaCryptoProvider::Portable,
    )?;
    let mut raw = [0u8; 36];
    raw[..13].copy_from_slice(b"\x42\x0bDEROOT00001");
    assert!(anchor.is_advertised(&CvcaFileView::parse(&raw)?)?);
    raw[..13].copy_from_slice(b"\x42\x0bDEROOT00009");
    assert!(!anchor.is_advertised(&CvcaFileView::parse(&raw)?)?);
    Ok(())
}
