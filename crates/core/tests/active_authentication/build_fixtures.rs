// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::active_authentication::{AaErrorReason, AaKey, AaPolicy, AaResponse};

use rmrtd_crypto::active_authentication::{AaCryptoProvider, SoftwareAaCrypto};

use serde::Deserialize;

use thiserror::Error;

#[derive(Debug, Error)]
pub(super) enum TestErrorReason {
    #[error("invalid public fixture")]
    Fixture,
    #[error("AA operation failed")]
    Aa(#[from] AaErrorReason),
    #[error("CMS operation failed")]
    Cms(#[from] rmrtd_core::errors::CmsErrorReason),
    #[error("secure messaging failed")]
    Messaging(#[from] rmrtd_core::SecureMessagingErrorReason),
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
    pub(super) kind: String,
    pub(super) bits: u32,
    pub(super) digest: String,
    pub(super) dg15: String,
    pub(super) dg14: Option<String>,
    pub(super) nonce: String,
    pub(super) signature: String,
    pub(super) representative: String,
    pub(super) valid: bool,
    pub(super) portable: bool,
}

pub(super) fn cases() -> Result<Vec<Case>, TestErrorReason> {
    let corpus: Corpus = serde_json::from_str(include_str!(
        "../../../../vectors/active_authentication/cases.json"
    ))
    .map_err(|_| TestErrorReason::Fixture)?;
    assert_eq!(corpus.schema_version, 1);
    assert_eq!(corpus.data_class, "public_synthetic_aa_vectors");
    assert_eq!(corpus.cases.len(), 185);
    Ok(corpus.cases)
}

pub(super) fn bytes(value: &str) -> Result<Vec<u8>, TestErrorReason> {
    hex::decode(value).map_err(|_| TestErrorReason::Fixture)
}

pub(super) fn case(id: &str) -> Result<Case, TestErrorReason> {
    cases()?
        .into_iter()
        .find(|row| row.id == id)
        .ok_or(TestErrorReason::Fixture)
}

pub(super) fn parse(
    row: &Case,
    provider: &impl AaCryptoProvider,
) -> Result<AaKey, TestErrorReason> {
    let dg15 = bytes(&row.dg15)?;
    let dg14 = row.dg14.as_deref().map(bytes).transpose()?;
    Ok(AaKey::parse(
        &dg15,
        dg14.as_deref(),
        AaPolicy::AllowReducedStrengthRsa,
        provider,
    )?)
}

pub(super) fn response(row: &Case) -> Result<AaResponse, TestErrorReason> {
    Ok(AaResponse::new(
        &bytes(&row.nonce)?,
        &bytes(&row.signature)?,
    )?)
}

pub(super) fn portable_key() -> Result<AaKey, TestErrorReason> {
    parse(&case("rsa_2048_sha256_b4")?, &SoftwareAaCrypto)
}
