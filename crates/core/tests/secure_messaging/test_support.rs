// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::{
    SecureMessagingErrorReason as Reason, SecureMessagingKeys, SecureMessagingPolicy,
    SecureMessagingSession, SecureMessagingSuite,
};
use rmrtd_crypto::primitives::{
    BlockMode, CipherDirection, KdfSuite, MacAlgorithm, PaddingBlock, SecretBytes,
    cipher_no_padding, compute_mac, pad_method2,
};
use thiserror::Error;
pub const DES_ENC: &str = "979ec13b1cbfe9dcd01ab0fed307eae5979ec13b1cbfe9dc";
pub const DES_MAC: &str = "f1cb1f1fb5adf208806b89dc579dc1f8f1cb1f1fb5adf208";
pub const SSC: &str = "887022120c06c226";
pub const SELECT: &str = "00a4020c02011e";
pub const SELECT_PROTECTED: &str = "0ca4020c158709016375432908c044f68e08bf8b92d635ff24f800";
pub const SELECT_RESPONSE: &str = "990290008e08fa855a5d4c50a8ed9000";
pub const READ: &str = "00b0000004";
pub const READ_PROTECTED: &str = "0cb000000d9701048e08ed6705417e96ba5500";
pub const READ_RESPONSE: &str = "8709019ff0ec34f9922651990290008e08ad55cc17140b2ded9000";
#[derive(Debug, Error)]
pub enum TestError {
    #[error("invalid hex fixture")]
    Hex(#[from] hex::FromHexError),
    #[error("secure messaging failed")]
    Sm(#[from] Reason),
    #[error("invalid fixture schema")]
    Fixture,
}
pub type TestResult = Result<(), TestError>;
pub fn bytes(value: &str) -> Result<Vec<u8>, TestError> {
    Ok(hex::decode(value)?)
}
pub fn keys(counter: &[u8]) -> Result<SecureMessagingKeys, TestError> {
    Ok(SecureMessagingKeys::new(
        SecureMessagingSuite::TripleDes,
        &bytes(DES_ENC)?,
        &bytes(DES_MAC)?,
        counter,
        SecureMessagingPolicy::AllowTripleDes,
    )?)
}
pub fn session() -> Result<SecureMessagingSession, TestError> {
    Ok(SecureMessagingSession::new(keys(&bytes(SSC)?)?))
}
pub fn awaiting() -> Result<SecureMessagingSession, TestError> {
    let mut session = session()?;
    session.wrap_apdu(&bytes(SELECT)?)?;
    session.unwrap_response(&bytes(SELECT_RESPONSE)?)?;
    session.wrap_apdu(&bytes(READ)?)?;
    Ok(session)
}
pub fn frame(tag: u8, value: &[u8]) -> Result<Vec<u8>, TestError> {
    let length = u8::try_from(value.len()).map_err(|_| TestError::Fixture)?;
    if length >= 128 {
        return Err(TestError::Fixture);
    }
    let mut out = vec![tag, length];
    out.extend_from_slice(value);
    Ok(out)
}
pub fn seal(objects: &[u8]) -> Result<Vec<u8>, TestError> {
    let mut input = bytes("887022120c06c22a")?;
    input.extend_from_slice(objects);
    let key = SecretBytes::from_slice(&bytes(DES_MAC)?).map_err(Reason::from)?;
    let mac = compute_mac(MacAlgorithm::RetailDesMethod2, &key, &input).map_err(Reason::from)?;
    let mut output = objects.to_vec();
    output.extend_from_slice(&frame(0x8e, &mac)?);
    output.extend_from_slice(&[0x90, 0]);
    Ok(output)
}
pub fn encrypt(plaintext: &[u8]) -> Result<Vec<u8>, TestError> {
    let key = SecretBytes::from_slice(&bytes(DES_ENC)?).map_err(Reason::from)?;
    let padded = pad_method2(plaintext, PaddingBlock::Des8).map_err(Reason::from)?;
    Ok(cipher_no_padding(
        KdfSuite::TripleDes,
        CipherDirection::Encrypt,
        BlockMode::Cbc,
        &key,
        &[0; 8],
        &padded,
    )
    .map_err(Reason::from)?
    .to_vec())
}
pub fn rejection(response: &[u8]) -> TestResult {
    let mut session = awaiting()?;
    assert!(matches!(
        session.unwrap_response(response),
        Err(Reason::ResponseAuthentication)
    ));
    assert!(session.is_defunct());
    assert!(matches!(
        session.expose_counter(),
        Err(Reason::SessionDefunct)
    ));
    assert!(matches!(
        session.wrap_apdu(&bytes(READ)?),
        Err(Reason::SessionDefunct)
    ));
    Ok(())
}
