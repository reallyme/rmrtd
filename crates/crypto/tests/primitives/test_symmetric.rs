// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_crypto::primitives::{
    BlockMode, CipherDirection, KdfSuite, MacAlgorithm, PrimitiveErrorReason as Reason,
    SecretBytes, cipher_no_padding, compute_mac,
};
fn hex(raw: &str) -> Result<Vec<u8>, Reason> {
    hex::decode(raw).map_err(|_| Reason::Length)
}
#[test]
fn nist_aes128_ecb_and_cbc_have_literal_answers() -> Result<(), Reason> {
    let key = SecretBytes::from_slice(&hex("2b7e151628aed2a6abf7158809cf4f3c")?)?;
    let message = hex("6bc1bee22e409f96e93d7e117393172a")?;
    for (mode, iv, ciphertext) in [
        (BlockMode::Ecb, vec![], "3ad77bb40d7a3660a89ecaf32466ef97"),
        (
            BlockMode::Cbc,
            hex("000102030405060708090a0b0c0d0e0f")?,
            "7649abac8119b246cee98e9b12e9197d",
        ),
    ] {
        let expected = hex(ciphertext)?;
        assert_eq!(
            cipher_no_padding(
                KdfSuite::Aes128,
                CipherDirection::Encrypt,
                mode,
                &key,
                &iv,
                &message
            )?
            .as_slice(),
            expected
        );
        assert_eq!(
            cipher_no_padding(
                KdfSuite::Aes128,
                CipherDirection::Decrypt,
                mode,
                &key,
                &iv,
                &expected
            )?
            .as_slice(),
            message
        );
    }
    Ok(())
}
#[test]
fn nist_cmac_empty_and_one_block_answers() -> Result<(), Reason> {
    let key = SecretBytes::from_slice(&hex("2b7e151628aed2a6abf7158809cf4f3c")?)?;
    assert_eq!(
        compute_mac(MacAlgorithm::AesCmac, &key, &[])?.as_slice(),
        hex("bb1d6929e95937287fa37d129b756746")?
    );
    assert_eq!(
        compute_mac(
            MacAlgorithm::AesCmac,
            &key,
            &hex("6bc1bee22e409f96e93d7e117393172a")?
        )?
        .as_slice(),
        hex("070a16b46b4d4144f79bdd9dd04a287c")?
    );
    Ok(())
}
#[test]
fn public_nonce_cmac_vector_matches_exact_tag_and_rejects_changed_tag() -> Result<(), Reason> {
    let key = SecretBytes::from_slice(&hex(include_str!(
        "../../../../vectors/positive/ca_mac_key_16.hex"
    )
    .trim())?)?;
    let nonce = hex(include_str!("../../../../vectors/positive/ca_nonce_32.hex").trim())?;
    let expected = hex(include_str!("../../../../vectors/positive/ca_nonce_cmac.hex").trim())?;
    let changed = hex(include_str!("../../../../vectors/negative/ca_nonce_cmac_bad.hex").trim())?;
    let actual = compute_mac(MacAlgorithm::AesCmac, &key, &nonce)?;
    assert!(rmrtd_crypto::ct_eq(&actual, &expected));
    assert!(!rmrtd_crypto::ct_eq(&actual, &changed));
    Ok(())
}
#[test]
fn icao_retail_mac_worked_example_is_independent() -> Result<(), Reason> {
    let key = SecretBytes::from_slice(&hex("7962d9ece03d1acd4c76089dce131543")?)?;
    let message = hex("72c29c2371cc9bdb65b779b8e8d37b29ecc154aa56a8799fae2f498f76ed92f2")?;
    assert_eq!(
        compute_mac(MacAlgorithm::RetailDesMethod2, &key, &message)?.as_slice(),
        hex("5f1448eea8ad90a7")?
    );
    Ok(())
}
#[test]
fn invalid_cipher_and_mac_boundaries_return_typed_failures() -> Result<(), Reason> {
    let key = SecretBytes::from_slice(&[0; 16])?;
    assert_eq!(
        cipher_no_padding(
            KdfSuite::Aes128,
            CipherDirection::Encrypt,
            BlockMode::Cbc,
            &key,
            &[0; 15],
            &[0; 16]
        )
        .err(),
        Some(Reason::Length)
    );
    assert_eq!(
        cipher_no_padding(
            KdfSuite::Aes128,
            CipherDirection::Encrypt,
            BlockMode::Ecb,
            &key,
            &[],
            &[0; 15]
        )
        .err(),
        Some(Reason::Length)
    );
    assert_eq!(
        compute_mac(
            MacAlgorithm::AesCmac,
            &SecretBytes::from_slice(&[0; 15])?,
            b"message"
        )
        .err(),
        Some(Reason::Length)
    );
    assert_eq!(
        compute_mac(
            MacAlgorithm::RetailDesMethod2,
            &SecretBytes::from_slice(&[0; 24].map(|_| 1))?,
            b"message"
        )?
        .len(),
        8
    );
    let mut invalid = [0; 24];
    invalid[23] = 1;
    assert_eq!(
        compute_mac(
            MacAlgorithm::RetailDesMethod2,
            &SecretBytes::from_slice(&invalid)?,
            b"message"
        )
        .err(),
        Some(Reason::Length)
    );
    Ok(())
}
