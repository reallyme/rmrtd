// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::{
    PassportValidationError, aes_cbc_decrypt_nopad, aes_cbc_encrypt_nopad, aes_ecb_encrypt_nopad,
    calc_hash, decode_asn1_length, decode_oid_der, des_cbc_decrypt_nopad, des_cbc_encrypt_nopad,
    des_ecb_encrypt_nopad, encode_asn1_length, encode_oid_data_object_80, encode_oid_der,
    int_to_bytes, pad_iso9797_method2, triple_des_cbc_decrypt_nopad, triple_des_cbc_encrypt_nopad,
    unpad_iso9797_method2, unwrap_data_object, wrap_data_object, xor_bytes,
};
use std::fs;
use std::path::PathBuf;

fn vectors_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("vectors")
}

fn load_hex(relative: &str) -> Result<Vec<u8>, PassportValidationError> {
    let path = vectors_root().join(relative);
    let raw = fs::read_to_string(&path).map_err(|_| PassportValidationError::InvalidField {
        field: rmrtd_core::errors::ValidationContext::TestVectorRead,
        reason: rmrtd_core::errors::ErrorReason::InvalidInput,
    })?;
    let compact: String = raw.chars().filter(|ch| !ch.is_whitespace()).collect();
    hex::decode(compact).map_err(|_| PassportValidationError::InvalidField {
        field: rmrtd_core::errors::ValidationContext::TestVectorHexDecode,
        reason: rmrtd_core::errors::ErrorReason::InvalidInput,
    })
}

#[test]
fn aes128_cbc_vector_matches_expected() -> Result<(), PassportValidationError> {
    let key = load_hex("positive/aes128_cbc_key.hex")?;
    let iv = load_hex("positive/aes128_cbc_iv.hex")?;
    let pt = load_hex("positive/aes128_cbc_plaintext.hex")?;
    let expected = load_hex("positive/aes128_cbc_ciphertext.hex")?;

    let actual = aes_cbc_encrypt_nopad(&key, &pt, &iv)?;
    assert_eq!(actual, expected);

    let decrypted = aes_cbc_decrypt_nopad(&key, &actual, &iv)?;
    assert_eq!(decrypted, pt);
    Ok(())
}

#[test]
fn aes128_ecb_vector_matches_expected() -> Result<(), PassportValidationError> {
    let key = load_hex("positive/aes128_ecb_key.hex")?;
    let pt = load_hex("positive/aes128_ecb_plaintext.hex")?;
    let expected = load_hex("positive/aes128_ecb_ciphertext.hex")?;

    let actual = aes_ecb_encrypt_nopad(&key, &pt)?;
    assert_eq!(actual, expected);
    Ok(())
}

#[test]
fn tdes_cbc_16_byte_key_vector_matches_expected() -> Result<(), PassportValidationError> {
    let key = load_hex("positive/tdes_cbc_key_16.hex")?;
    let iv = load_hex("positive/tdes_cbc_iv.hex")?;
    let pt = load_hex("positive/tdes_cbc_plaintext.hex")?;
    let expected = load_hex("positive/tdes_cbc_ciphertext.hex")?;

    let actual = triple_des_cbc_encrypt_nopad(&key, &pt, &iv)?;
    assert_eq!(actual, expected);

    let decrypted = triple_des_cbc_decrypt_nopad(&key, &actual, &iv)?;
    assert_eq!(decrypted, pt);
    Ok(())
}

#[test]
fn des_ecb_known_answer_vector_matches_expected() -> Result<(), PassportValidationError> {
    let key = load_hex("positive/des_ecb_key.hex")?;
    let pt = load_hex("positive/des_ecb_plaintext.hex")?;
    let expected = load_hex("positive/des_ecb_ciphertext.hex")?;

    let actual = des_ecb_encrypt_nopad(&key, &pt)?;
    assert_eq!(actual, expected);
    Ok(())
}

#[test]
fn des_cbc_roundtrip_works() -> Result<(), PassportValidationError> {
    let key = load_hex("positive/des_ecb_key.hex")?;
    let iv = load_hex("positive/tdes_cbc_iv.hex")?;
    let pt = load_hex("positive/tdes_cbc_plaintext.hex")?;

    let ct = des_cbc_encrypt_nopad(&key, &pt, &iv)?;
    let back = des_cbc_decrypt_nopad(&key, &ct, &iv)?;
    assert_eq!(back, pt);
    Ok(())
}

#[test]
fn iso9797_padding_roundtrip() -> Result<(), PassportValidationError> {
    let data = b"ABC";
    let padded = pad_iso9797_method2(data, 8)?;
    assert_eq!(padded.len() % 8, 0);
    let unpadded = unpad_iso9797_method2(&padded)?;
    assert_eq!(unpadded.as_slice(), data);
    Ok(())
}

#[test]
fn asn1_length_encode_decode_vectors() -> Result<(), PassportValidationError> {
    let enc_short = encode_asn1_length(0x7F)?;
    assert_eq!(enc_short, vec![0x7F]);
    let dec_short = decode_asn1_length(&enc_short)?;
    assert_eq!(dec_short, (0x7F, 1));

    let enc_mid = encode_asn1_length(0x80)?;
    assert_eq!(enc_mid, vec![0x81, 0x80]);
    let dec_mid = decode_asn1_length(&enc_mid)?;
    assert_eq!(dec_mid, (0x80, 2));

    let enc_long = encode_asn1_length(0x0123)?;
    assert_eq!(enc_long, vec![0x82, 0x01, 0x23]);
    let dec_long = decode_asn1_length(&enc_long)?;
    assert_eq!(dec_long, (0x0123, 3));

    Ok(())
}

#[test]
fn xor_and_hash_utils_behave() -> Result<(), PassportValidationError> {
    let lhs = [0xAA_u8, 0x55, 0x00];
    let rhs = [0x0F_u8, 0xF0, 0xFF];
    let out = xor_bytes(&lhs, &rhs)?;
    assert_eq!(out, vec![0xA5, 0xA5, 0xFF]);

    let sha256 = calc_hash(b"abc", "sha256")?;
    assert_eq!(
        hex::encode(sha256),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    Ok(())
}

#[test]
fn int_to_bytes_behavior() {
    assert_eq!(int_to_bytes(0, true), vec![0]);
    assert_eq!(int_to_bytes(0x1234, true), vec![0x12, 0x34]);
    let full = int_to_bytes(0x1234, false);
    assert!(full.ends_with(&[0x12, 0x34]));
}

#[test]
fn oid_encode_decode_roundtrip_and_tag80_variant() -> Result<(), PassportValidationError> {
    let oid = "0.4.0.127.0.7.2.2.3.1.1";
    let encoded = encode_oid_der(oid)?;
    let decoded = decode_oid_der(&encoded)?;
    assert_eq!(decoded, oid);

    let do80 = encode_oid_data_object_80(oid)?;
    assert_eq!(do80.first(), Some(&0x80));
    assert_eq!(do80[1..], encoded[1..]);
    Ok(())
}

#[test]
fn wrap_and_unwrap_data_object_match() -> Result<(), PassportValidationError> {
    let payload = [0x01_u8, 0x02, 0x03, 0x04];
    let wrapped = wrap_data_object(0x84, &payload)?;
    let unwrapped = unwrap_data_object(0x84, &wrapped)?;
    assert_eq!(unwrapped.as_slice(), payload);
    Ok(())
}

#[test]
fn unwrap_data_object_rejects_wrong_tag() -> Result<(), PassportValidationError> {
    let payload = [0xAA_u8, 0xBB];
    let wrapped = wrap_data_object(0x84, &payload)?;
    let result = unwrap_data_object(0x83, &wrapped);
    assert!(matches!(
        result,
        Err(PassportValidationError::InvalidDataPassed(_))
    ));
    Ok(())
}

#[test]
fn decode_oid_rejects_non_canonical_arc() {
    let non_canonical = [0x06_u8, 0x02, 0x80, 0x01];
    let result = decode_oid_der(&non_canonical);
    assert!(matches!(
        result,
        Err(PassportValidationError::InvalidAsn1Value(_))
    ));
}
