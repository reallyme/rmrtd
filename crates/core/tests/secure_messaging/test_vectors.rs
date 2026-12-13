// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{
    DES_ENC, DES_MAC, READ, READ_PROTECTED, READ_RESPONSE, SELECT, SELECT_PROTECTED,
    SELECT_RESPONSE, SSC, TestError, TestResult, bytes, session,
};
use rmrtd_core::{
    SecureMessagingKeys, SecureMessagingPolicy, SecureMessagingSession, SecureMessagingSuite,
};
use serde::Deserialize;
#[test]
fn appendix_d_select_and_read_exact_wire_transcript() -> TestResult {
    let mut session = session()?;
    assert_eq!(
        session.wrap_apdu(&bytes(SELECT)?)?.encoded(),
        bytes(SELECT_PROTECTED)?
    );
    assert_eq!(session.expose_counter()?, bytes("887022120c06c227")?);
    let response = session.unwrap_response(&bytes(SELECT_RESPONSE)?)?;
    assert_eq!(response.status_word(), 0x9000);
    assert!(response.data().is_empty());
    assert_eq!(
        session.wrap_apdu(&bytes(READ)?)?.encoded(),
        bytes(READ_PROTECTED)?
    );
    let response = session.unwrap_response(&bytes(READ_RESPONSE)?)?;
    assert_eq!(response.data(), bytes("60145f01")?);
    assert_eq!(response.status_word(), 0x9000);
    assert_eq!(session.expose_counter()?, bytes("887022120c06c22a")?);
    assert_eq!(
        session.wrap_apdu(&bytes("00b0000412")?)?.encoded(),
        bytes("0cb000040d9701128e082ea28a70f3c7b53500")?
    );
    let response = session.unwrap_response(&bytes(
        "871901fb9235f4e4037f2327dcc8964f1f9b8c30f42c8e2fff224a990290008e08c8b2787eaea07d749000",
    )?)?;
    assert_eq!(
        response.data(),
        bytes("04303130365f36063034303030305c026175")?
    );
    assert_eq!(session.expose_counter()?, bytes("887022120c06c22c")?);
    Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixtures {
    schema_version: u8,
    source: String,
    provider: String,
    cases: Vec<Fixture>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    suite: u16,
    encryption_key: String,
    authentication_key: String,
    counter: String,
    command: String,
    protected_command: String,
    response: String,
    plaintext: String,
    status: u16,
    final_counter: String,
}
#[test]
fn independent_aes_128_192_256_transcripts_and_full_width_carry() -> TestResult {
    let fixtures: Fixtures = serde_json::from_str(include_str!(
        "../../../../vectors/secure_messaging/aes.json"
    ))
    .map_err(|_| TestError::Fixture)?;
    assert_eq!(fixtures.schema_version, 1);
    assert!(fixtures.source.contains("NIST SP 800-38B"));
    assert!(fixtures.provider.starts_with("OpenSSL"));
    assert_eq!(fixtures.cases.len(), 9);
    for fixture in fixtures.cases {
        let suite = match fixture.suite {
            128 => SecureMessagingSuite::Aes128,
            192 => SecureMessagingSuite::Aes192,
            256 => SecureMessagingSuite::Aes256,
            _ => return Err(TestError::Fixture),
        };
        let keys = SecureMessagingKeys::new(
            suite,
            &bytes(&fixture.encryption_key)?,
            &bytes(&fixture.authentication_key)?,
            &bytes(&fixture.counter)?,
            SecureMessagingPolicy::ModernOnly,
        )?;
        let mut session = SecureMessagingSession::new(keys);
        assert_eq!(
            session.wrap_apdu(&bytes(&fixture.command)?)?.encoded(),
            bytes(&fixture.protected_command)?
        );
        let response = session.unwrap_response(&bytes(&fixture.response)?)?;
        assert_eq!(response.data(), bytes(&fixture.plaintext)?);
        assert_eq!(response.status_word(), fixture.status);
        assert_eq!(session.expose_counter()?, bytes(&fixture.final_counter)?);
    }
    Ok(())
}
#[test]
fn bac_result_is_consumed_into_a_protected_channel() -> TestResult {
    use rmrtd_core::bac::{BacKey, BacPending, BacPolicy, BacStaticKeys};
    use rmrtd_crypto::random::{CryptoError, RngOutputKind, SecureRandom};
    struct Fixed;
    impl SecureRandom for Fixed {
        fn fill_secure(&mut self, out: &mut [u8], _kind: RngOutputKind) -> Result<(), CryptoError> {
            let literal = if out.len() == 8 {
                "781723860c06c226"
            } else {
                "0b795240cb7049b01c19b33e32804f0b"
            };
            let raw = hex::decode(literal).map_err(|_| CryptoError::PRIMITIVE_INVALID_LENGTH)?;
            out.copy_from_slice(&raw);
            Ok(())
        }
    }
    let key = BacKey::new("L898902C<", "690806", "940623").map_err(|_| TestError::Fixture)?;
    let keys = BacStaticKeys::from_key(&key).map_err(|_| TestError::Fixture)?;
    let pending = BacPending::start(
        keys,
        BacPolicy::Enabled,
        &bytes("4608f91988702212")?,
        &mut Fixed,
    )
    .map_err(|_| TestError::Fixture)?;
    let bac = pending
        .finish(&bytes(
            "46b9342a41396cd7386bf5803104d7cedc122b9132139baf2eedc94ee178534f2f2d235d074d7449",
        )?)
        .map_err(|_| TestError::Fixture)?;
    let mut session = SecureMessagingSession::new(SecureMessagingKeys::from_bac(
        bac,
        SecureMessagingPolicy::AllowTripleDes,
    )?);
    assert_eq!(session.expose_counter()?, bytes(SSC)?);
    assert_eq!(
        session.wrap_apdu(&bytes(SELECT)?)?.encoded(),
        bytes(SELECT_PROTECTED)?
    );
    let direct = SecureMessagingKeys::new(
        SecureMessagingSuite::TripleDes,
        &bytes(DES_ENC)?,
        &bytes(DES_MAC)?,
        &bytes(SSC)?,
        SecureMessagingPolicy::ModernOnly,
    );
    assert!(matches!(
        direct,
        Err(rmrtd_core::SecureMessagingErrorReason::Policy)
    ));
    Ok(())
}
