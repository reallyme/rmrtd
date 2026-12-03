// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::pace_support;
use rmrtd_core::terminal_authentication::{
    CvcDate, CvcTrustAnchor, TaCryptoProvider, TaErrorReason, TaPolicy, ValidatedTaChain,
};

use serde::Deserialize;

use thiserror::Error;

#[derive(Debug, Error)]
pub(super) enum TestErrorReason {
    #[error("synthetic fixture invalid")]
    Fixture,
    #[error("certificate validation failed: {0}")]
    Ta(#[from] TaErrorReason),
    #[error("TA exchange failed")]
    Protocol(#[from] rmrtd_core::terminal_authentication::TaError),
    #[error("CA preparation failed")]
    Ca(#[from] rmrtd_core::chip_authentication::CaErrorReason),
    #[error("CA exchange failed")]
    CaProtocol(#[from] rmrtd_core::chip_authentication::CaError),
    #[error("secure messaging failed")]
    Messaging(#[from] rmrtd_core::SecureMessagingErrorReason),
    #[error("PACE fixture execution failed")]
    Pace(#[from] pace_support::TestErrorReason),
    #[cfg(feature = "host-crypto")]
    #[error("issuer authentication failed")]
    Cms(#[from] rmrtd_core::errors::CmsErrorReason),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Corpus {
    pub(super) schema_version: u32,
    pub(super) data_class: String,
    pub(super) cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Case {
    pub(super) id: String,
    pub(super) domain: Option<u8>,
    pub(super) algorithm: String,
    pub(super) root: String,
    pub(super) chain: Vec<String>,
    pub(super) rights: u8,
    pub(super) legacy: bool,
    pub(super) bodies: Vec<String>,
}

pub(super) fn cases() -> Result<Vec<Case>, TestErrorReason> {
    let corpus: Corpus = serde_json::from_str(include_str!(
        "../../../../vectors/terminal_authentication/cases.json"
    ))
    .map_err(|_| TestErrorReason::Fixture)?;
    assert_eq!(corpus.schema_version, 1);
    assert_eq!(corpus.data_class, "public_synthetic_cvc");
    assert_eq!(corpus.cases.len(), 65);
    Ok(corpus.cases)
}

pub(super) fn hex(raw: &str) -> Result<Vec<u8>, TestErrorReason> {
    hex::decode(raw).map_err(|_| TestErrorReason::Fixture)
}

pub(super) fn today() -> Result<CvcDate, TestErrorReason> {
    Ok(CvcDate::from_ymd(2026, 1, 1)?)
}

pub(super) fn policy(case: &Case) -> TaPolicy {
    if case.id.starts_with("icao_") {
        TaPolicy::Icao
    } else if case.legacy {
        TaPolicy::AllowReducedStrength
    } else {
        TaPolicy::ModernEac
    }
}

pub(super) fn decoded_chain(case: &Case) -> Result<Vec<Vec<u8>>, TestErrorReason> {
    case.chain.iter().map(|s| hex(s)).collect()
}

pub(super) fn validate<'a>(
    case: &Case,
    raw: &'a [Vec<u8>],
    provider: TaCryptoProvider,
) -> Result<ValidatedTaChain<'a>, TestErrorReason> {
    let anchor =
        CvcTrustAnchor::from_trusted_certificate(&hex(&case.root)?, policy(case), provider)?;
    let borrowed: Vec<&[u8]> = raw.iter().map(Vec::as_slice).collect();
    Ok(ValidatedTaChain::validate(
        &anchor,
        &borrowed,
        today()?,
        policy(case),
        provider,
    )?)
}
