// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{READ_RESPONSE, TestResult, awaiting, bytes, encrypt, frame, rejection, seal};
use rmrtd_core::SecureMessagingErrorReason as Reason;
#[test]
fn independent_forgery_builder_matches_the_published_response() -> TestResult {
    let input = bytes(READ_RESPONSE)?;
    assert_eq!(seal(&input[..15])?, input);
    Ok(())
}
#[test]
fn every_response_bit_and_every_truncation_fails_closed() -> TestResult {
    let response = bytes(READ_RESPONSE)?;
    for position in 0..response.len() {
        rejection(&response[..position])?;
        for bit in 0..8 {
            let mut changed = response.clone();
            changed[position] ^= 1 << bit;
            rejection(&changed)?;
        }
    }
    Ok(())
}
#[test]
fn authenticated_status_is_required_and_unique() -> TestResult {
    let input = bytes(READ_RESPONSE)?;
    let encrypted = &input[..11];
    rejection(&seal(encrypted)?)?;
    let mut duplicate = encrypted.to_vec();
    duplicate.extend_from_slice(&bytes("9902900099026282")?);
    rejection(&seal(&duplicate)?)?;
    for length in [0, 1, 3, 4] {
        let mut bad = encrypted.to_vec();
        bad.extend_from_slice(&frame(0x99, &vec![0; length])?);
        rejection(&seal(&bad)?)?;
    }
    let mut objects = encrypted.to_vec();
    objects.extend_from_slice(&bytes("99026282")?);
    let mut session = awaiting()?;
    let response = session.unwrap_response(&seal(&objects)?)?;
    assert_eq!(response.status_word(), 0x6282);
    assert!(!session.is_defunct());
    Ok(())
}
#[test]
fn authenticated_reordering_duplicates_and_unknown_objects_are_rejected() -> TestResult {
    let input = bytes(READ_RESPONSE)?;
    let encrypted = &input[..11];
    let status = &input[11..15];
    let mut reordered = status.to_vec();
    reordered.extend_from_slice(encrypted);
    rejection(&seal(&reordered)?)?;
    let mut duplicate = encrypted.to_vec();
    duplicate.extend_from_slice(encrypted);
    duplicate.extend_from_slice(status);
    rejection(&seal(&duplicate)?)?;
    for tag in [0x00, 0x01, 0x85, 0x88, 0x97, 0x9a, 0xff] {
        let mut extra = encrypted.to_vec();
        extra.extend_from_slice(&[tag, 0]);
        extra.extend_from_slice(status);
        rejection(&seal(&extra)?)?;
    }
    Ok(())
}
#[test]
fn mac_must_be_last_exactly_eight_bytes_and_outer_status_success() -> TestResult {
    let response = bytes(READ_RESPONSE)?;
    let mut trailing = response.clone();
    trailing.splice(25..25, [0x99, 0]);
    rejection(&trailing)?;
    for length in [0, 1, 7, 9, 16] {
        let mut bad = response[..15].to_vec();
        bad.extend_from_slice(&frame(0x8e, &vec![0; length])?);
        bad.extend_from_slice(&[0x90, 0]);
        rejection(&bad)?;
    }
    let mut outer = response;
    let end = outer.len();
    outer[end - 2..].copy_from_slice(&[0x69, 0x88]);
    rejection(&outer)?;
    rejection(&[0x69, 0x88])?;
    Ok(())
}
#[test]
fn authenticated_marker_parity_padding_and_cipher_width_are_enforced() -> TestResult {
    let input = bytes(READ_RESPONSE)?;
    let mut marker = input[..15].to_vec();
    marker[2] = 2;
    rejection(&seal(&marker)?)?;
    let mut wrong_tag = frame(0x85, &input[3..11])?;
    wrong_tag.extend_from_slice(&input[11..15]);
    rejection(&seal(&wrong_tag)?)?;
    for length in [0, 1, 7, 9, 15, 17] {
        let mut value = vec![1];
        value.extend_from_slice(&vec![0; length]);
        let mut objects = frame(0x87, &value)?;
        objects.extend_from_slice(&input[11..15]);
        rejection(&seal(&objects)?)?;
    }
    use rmrtd_crypto::primitives::{
        BlockMode, CipherDirection, KdfSuite, SecretBytes, cipher_no_padding,
    };
    let key = SecretBytes::from_slice(&bytes(super::support::DES_ENC)?).map_err(Reason::from)?;
    for invalid in [[0; 8], [0x81; 8], [0x80, 0, 0, 0, 0, 0, 0, 1]] {
        let ciphertext = cipher_no_padding(
            KdfSuite::TripleDes,
            CipherDirection::Encrypt,
            BlockMode::Cbc,
            &key,
            &[0; 8],
            &invalid,
        )
        .map_err(Reason::from)?;
        let mut value = vec![1];
        value.extend_from_slice(&ciphertext);
        let mut objects = frame(0x87, &value)?;
        objects.extend_from_slice(&input[11..15]);
        rejection(&seal(&objects)?)?;
    }
    Ok(())
}
#[test]
fn response_plaintext_is_bounded_by_the_outstanding_le() -> TestResult {
    for plain in [&[][..], &[0x42; 5][..]] {
        let encrypted = encrypt(plain)?;
        let mut value = vec![1];
        value.extend_from_slice(&encrypted);
        let mut objects = frame(0x87, &value)?;
        objects.extend_from_slice(&[0x99, 2, 0x90, 0]);
        rejection(&seal(&objects)?)?;
    }
    Ok(())
}
#[test]
fn authenticated_ber_lengths_preserve_mac_input_and_response_bounds() -> TestResult {
    let input = bytes(READ_RESPONSE)?;
    for prefix in [&[0x81, 9][..], &[0x82, 0, 9][..], &[0x83, 0, 0, 9][..]] {
        let mut objects = vec![0x87];
        objects.extend_from_slice(prefix);
        objects.extend_from_slice(&input[2..15]);
        let encoded = seal(&objects)?;
        let mut session = awaiting()?;
        let response = session.unwrap_response(&encoded)?;
        assert_eq!(response.data(), bytes("60145f01")?);
        assert_eq!(response.status_word(), 0x9000);
        assert!(!session.is_defunct());

        // An equivalent value with different length octets is a different MAC
        // input. Retaining the original authenticator must still fail closed.
        objects.extend_from_slice(&input[15..]);
        rejection(&objects)?;
    }
    for malformed in [
        &[0x87, 0x80][..],
        &[0x87, 0x84, 0xff, 0xff, 0xff, 0xff][..],
        &[0x87, 0x82, 0, 9][..],
    ] {
        let mut response = malformed.to_vec();
        response.extend_from_slice(&input[2..]);
        rejection(&response)?;
    }
    rejection(&vec![0; 65_539])?;
    Ok(())
}

#[test]
fn an_authenticated_response_cannot_move_between_counter_positions() -> TestResult {
    let mut fresh = super::support::session()?;
    fresh.wrap_apdu(&bytes(super::support::READ)?)?;
    assert!(matches!(
        fresh.unwrap_response(&bytes(READ_RESPONSE)?),
        Err(Reason::ResponseAuthentication)
    ));
    assert!(fresh.is_defunct());
    Ok(())
}

#[test]
fn authenticated_padding_cannot_include_an_extra_zero_block() -> TestResult {
    use rmrtd_crypto::primitives::{
        BlockMode, CipherDirection, KdfSuite, SecretBytes, cipher_no_padding,
    };
    let key = SecretBytes::from_slice(&bytes(super::support::DES_ENC)?).map_err(Reason::from)?;
    let mut redundant = [0; 16];
    redundant[..5].copy_from_slice(&[1, 2, 3, 4, 0x80]);
    let ciphertext = cipher_no_padding(
        KdfSuite::TripleDes,
        CipherDirection::Encrypt,
        BlockMode::Cbc,
        &key,
        &[0; 8],
        &redundant,
    )
    .map_err(Reason::from)?;
    let mut value = vec![1];
    value.extend_from_slice(&ciphertext);
    let mut objects = frame(0x87, &value)?;
    objects.extend_from_slice(&[0x99, 2, 0x90, 0]);
    rejection(&seal(&objects)?)?;
    Ok(())
}
