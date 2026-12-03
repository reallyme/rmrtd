// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{AaKey, AaNonce, DigestAlgorithm};
use crate::active_authentication::{AaErrorReason, AaPolicy};
use rmrtd_crypto::active_authentication::SoftwareAaCrypto;
use serde_json::Value;
use thiserror::Error;
#[derive(Debug, Error)]
enum TestErrorReason {
    #[error("invalid public fixture")]
    Fixture,
    #[error("AA failed")]
    Aa(#[from] AaErrorReason),
}
fn field<'a>(value: &'a Value, name: &str) -> Result<&'a str, TestErrorReason> {
    value[name].as_str().ok_or(TestErrorReason::Fixture)
}
fn bytes(value: &str) -> Result<Vec<u8>, TestErrorReason> {
    hex::decode(value).map_err(|_| TestErrorReason::Fixture)
}
#[test]
fn icao_appendix_f_recovery_digest_and_command() -> Result<(), TestErrorReason> {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../../../vectors/active_authentication/icao_appendix_f.json"
    ))
    .map_err(|_| TestErrorReason::Fixture)?;
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../../../../vectors/active_authentication/cases.json"
    ))
    .map_err(|_| TestErrorReason::Fixture)?;
    let dg15 = bytes(field(&corpus["cases"][0], "dg15")?)?;
    let key = AaKey::parse(
        &dg15,
        None,
        AaPolicy::AllowReducedStrengthRsa,
        &SoftwareAaCrypto,
    )?;
    let nonce = AaNonce::from_slice(&bytes(field(&fixture, "nonce")?)?)?;
    let representative = bytes(field(&fixture, "representative")?)?;
    assert_eq!(representative.len(), 128);
    assert_eq!(bytes(field(&fixture, "signature")?)?.len(), 128);
    assert_eq!(
        key.verify_representative(&representative, &nonce)?,
        DigestAlgorithm::Sha1
    );
    let m1 = bytes(field(&fixture, "m1")?)?;
    assert_eq!(
        rmrtd_crypto::primitives::digest_parts(DigestAlgorithm::Sha1, &[&m1, nonce.bytes()])
            .map_err(|_| TestErrorReason::Fixture)?
            .as_slice(),
        bytes(field(&fixture, "digest")?)?
    );
    assert_eq!(
        crate::active_authentication::AaCommand::new(&key, &nonce, None)?.encoded(),
        bytes(field(&fixture, "command")?)?
    );
    Ok(())
}
