// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{TestErrorReason, bytes, case, parse, portable_key};
use rmrtd_core::active_authentication::{
    AaCommand, AaErrorReason as R, AaNonce, AaTransport, AaTransportErrorReason,
    MAX_AA_RESPONSE_BYTES, collect_active_authentication,
};
use rmrtd_core::{
    SecureMessagingErrorReason, SecureMessagingKeys, SecureMessagingPolicy, SecureMessagingSession,
    SecureMessagingSuite,
};
use rmrtd_crypto::active_authentication::SoftwareAaCrypto;
use serde::Deserialize;
struct Transport {
    expected: Vec<u8>,
    response: Vec<u8>,
    failure: Option<AaTransportErrorReason>,
    reported: Option<usize>,
    calls: usize,
}
impl AaTransport for Transport {
    fn transmit(
        &mut self,
        command: &[u8],
        output: &mut [u8],
    ) -> Result<usize, AaTransportErrorReason> {
        assert_eq!(command, self.expected);
        self.calls += 1;
        if let Some(error) = self.failure {
            return Err(error);
        }
        assert!(self.response.len() <= output.len());
        output[..self.response.len()].copy_from_slice(&self.response);
        Ok(self.reported.unwrap_or(self.response.len()))
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Protected {
    schema_version: u32,
    data_class: String,
    cases: Vec<Wire>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    suite: u8,
    encryption: String,
    authentication: String,
    command: String,
    response: String,
    denied: String,
}
fn suite(value: u8) -> Result<SecureMessagingSuite, TestErrorReason> {
    match value {
        0 => Ok(SecureMessagingSuite::TripleDes),
        1 => Ok(SecureMessagingSuite::Aes128),
        2 => Ok(SecureMessagingSuite::Aes192),
        3 => Ok(SecureMessagingSuite::Aes256),
        _ => Err(TestErrorReason::Fixture),
    }
}
fn channel(row: &Wire) -> Result<SecureMessagingSession, TestErrorReason> {
    Ok(SecureMessagingSession::new(SecureMessagingKeys::new(
        suite(row.suite)?,
        &bytes(&row.encryption)?,
        &bytes(&row.authentication)?,
        &vec![0; if row.suite == 0 { 8 } else { 16 }],
        SecureMessagingPolicy::AllowTripleDes,
    )?))
}
fn wire(row: &Wire, response: &str) -> Result<Transport, TestErrorReason> {
    Ok(Transport {
        expected: bytes(&row.command)?,
        response: bytes(response)?,
        failure: None,
        reported: None,
        calls: 0,
    })
}
#[test]
fn response_budget_selects_short_or_extended_apdus() -> Result<(), TestErrorReason> {
    let nonce = AaNonce::from_slice(&[1; 8])?;
    for (bits, plain, des, aes) in [
        (1024, false, false, false),
        (1792, false, false, true),
        (1848, false, false, true),
        (2048, false, true, true),
        (3072, true, true, true),
        (4096, true, true, true),
    ] {
        let key = parse(&case(&format!("rsa_{bits}_sha256_b4"))?, &SoftwareAaCrypto)?;
        for (suite, extended) in [
            (None, plain),
            (Some(SecureMessagingSuite::TripleDes), des),
            (Some(SecureMessagingSuite::Aes128), aes),
        ] {
            let command = AaCommand::new(&key, &nonce, suite)?;
            assert_eq!(command.encoded().len(), if extended { 17 } else { 14 });
            assert_eq!(&command.encoded()[..4], &[0, 0x88, 0, 0]);
            assert_eq!(
                command.encoded(),
                if extended {
                    [&[0, 0x88, 0, 0, 0, 0, 8][..], &[1; 8], &[0, 0]].concat()
                } else {
                    [&[0, 0x88, 0, 0, 8][..], &[1; 8], &[0]].concat()
                }
            );
        }
    }
    Ok(())
}
#[test]
fn plain_collection_enforces_success_lengths_and_never_retries() -> Result<(), TestErrorReason> {
    let key = portable_key()?;
    let nonce = AaNonce::from_slice(&[1; 8])?;
    let command = AaCommand::new(&key, &nonce, None)?;
    for status in [0x9000_u16, 0x6100, 0x6c00, 0x6982] {
        let mut transport = Transport {
            expected: command.encoded().to_vec(),
            response: [&[1; 256][..], &status.to_be_bytes()].concat(),
            failure: None,
            reported: None,
            calls: 0,
        };
        let result = collect_active_authentication(&key, &nonce, None, &mut transport);
        if status == 0x9000 {
            assert_eq!(result?.signature(), [1; 256]);
        } else {
            assert_eq!(result.err(), Some(R::Denied(status)));
        }
        assert_eq!(transport.calls, 1);
    }
    for length in [0, 1, MAX_AA_RESPONSE_BYTES + 1, usize::MAX] {
        let mut transport = Transport {
            expected: command.encoded().to_vec(),
            response: vec![],
            failure: None,
            reported: Some(length),
            calls: 0,
        };
        assert_eq!(
            collect_active_authentication(&key, &nonce, None, &mut transport).err(),
            Some(R::Length)
        );
        assert_eq!(transport.calls, 1);
    }
    for length in [0, 1, 255, 257, 1024] {
        let mut transport = Transport {
            expected: command.encoded().to_vec(),
            response: [vec![1; length], vec![0x90, 0]].concat(),
            failure: None,
            reported: None,
            calls: 0,
        };
        assert_eq!(
            collect_active_authentication(&key, &nonce, None, &mut transport).err(),
            Some(R::Length)
        );
        assert_eq!(transport.calls, 1);
    }
    Ok(())
}
#[test]
fn four_independent_protected_response_suites_and_terminal_failures() -> Result<(), TestErrorReason>
{
    let corpus: Protected = serde_json::from_str(include_str!(
        "../../../../vectors/active_authentication/protected.json"
    ))
    .map_err(|_| TestErrorReason::Fixture)?;
    assert_eq!(corpus.schema_version, 1);
    assert_eq!(corpus.data_class, "public_synthetic_aa_wire");
    assert_eq!(corpus.cases.len(), 4);
    let key = portable_key()?;
    let row = case("rsa_2048_sha256_b4")?;
    let nonce = AaNonce::from_slice(&bytes(&row.nonce)?)?;
    for entry in corpus.cases {
        let mut channel = channel(&entry)?;
        let mut transport = wire(&entry, &entry.response)?;
        let collected =
            collect_active_authentication(&key, &nonce, Some(&mut channel), &mut transport)?;
        assert_eq!(collected.signature(), bytes(&row.signature)?);
        assert!(!channel.is_defunct());
        assert_eq!(channel.expose_counter()?.last(), Some(&2));
        for fault in 0..5 {
            let mut channel = super::transport::channel(&entry)?;
            let mut transport = wire(&entry, &entry.response)?;
            let expected = match fault {
                0 => {
                    let last = transport
                        .response
                        .last_mut()
                        .ok_or(TestErrorReason::Fixture)?;
                    *last ^= 1;
                    R::Messaging(SecureMessagingErrorReason::ResponseAuthentication)
                }
                1 => {
                    transport.response = bytes(&entry.denied)?;
                    R::Denied(0x6982)
                }
                2 => {
                    transport.failure = Some(AaTransportErrorReason::Cancelled);
                    R::Transport(AaTransportErrorReason::Cancelled)
                }
                3 => {
                    transport.failure = Some(AaTransportErrorReason::Disconnected);
                    R::Transport(AaTransportErrorReason::Disconnected)
                }
                _ => {
                    transport.reported = Some(usize::MAX);
                    R::Length
                }
            };
            assert_eq!(
                collect_active_authentication(&key, &nonce, Some(&mut channel), &mut transport)
                    .err(),
                Some(expected)
            );
            assert!(channel.is_defunct());
            assert_eq!(transport.calls, 1);
        }
    }
    Ok(())
}
