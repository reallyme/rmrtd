// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{CARD, FixedRandom, REQUEST, RESPONSE, TestResult, bytes, keys, pending};
use rmrtd_core::bac::{BacErrorReason, BacPending, BacPolicy, BacSession};
use rmrtd_crypto::primitives::{
    BlockMode, CipherDirection, KdfSuite, MacAlgorithm, SecretBytes, cipher_no_padding, compute_mac,
};

#[test]
fn appendix_d_request_session_keys_and_counter() -> TestResult {
    let pending = pending()?;
    assert_eq!(pending.command_data(), bytes(REQUEST)?);
    assert_eq!(format!("{pending:?}"), "BacPending([REDACTED])");
    let session = pending.finish(&bytes(RESPONSE)?)?;
    assert_eq!(
        session.encryption_key(),
        bytes("979ec13b1cbfe9dcd01ab0fed307eae5979ec13b1cbfe9dc")?
    );
    assert_eq!(
        session.authentication_key(),
        bytes("f1cb1f1fb5adf208806b89dc579dc1f8f1cb1f1fb5adf208")?
    );
    assert_eq!(session.expose_initial_counter(), bytes("887022120c06c226")?);
    assert_eq!(format!("{session:?}"), "BacSession([REDACTED])");
    fn erased<T: zeroize::ZeroizeOnDrop>() {}
    erased::<BacPending>();
    erased::<BacSession>();
    Ok(())
}
#[test]
fn every_response_bit_is_authenticated_before_use() -> TestResult {
    for index in 0..40 {
        for bit in 0..8 {
            let mut response = bytes(RESPONSE)?;
            response[index] ^= 1 << bit;
            assert!(matches!(
                pending()?.finish(&response),
                Err(BacErrorReason::Authentication)
            ));
        }
    }
    Ok(())
}
#[test]
fn authenticate_exact_response_length() -> TestResult {
    for size in 0..=80 {
        if size != 40 {
            assert!(matches!(
                pending()?.finish(&vec![0; size]),
                Err(BacErrorReason::Length)
            ));
        }
    }
    Ok(())
}
fn response_with_nonce_mutation(index: usize) -> Result<Vec<u8>, super::support::TestError> {
    let keys = keys()?;
    let enc = SecretBytes::from_slice(keys.encryption_key()).map_err(BacErrorReason::from)?;
    let mac = SecretBytes::from_slice(keys.authentication_key()).map_err(BacErrorReason::from)?;
    let received = bytes(RESPONSE)?;
    let mut plaintext = cipher_no_padding(
        KdfSuite::TripleDes,
        CipherDirection::Decrypt,
        BlockMode::Cbc,
        &enc,
        &[0; 8],
        &received[..32],
    )
    .map_err(BacErrorReason::from)?;
    plaintext.as_mut_slice()[index] ^= 1;
    let ciphertext = cipher_no_padding(
        KdfSuite::TripleDes,
        CipherDirection::Encrypt,
        BlockMode::Cbc,
        &enc,
        &[0; 8],
        &plaintext,
    )
    .map_err(BacErrorReason::from)?;
    let tag = compute_mac(MacAlgorithm::RetailDesMethod2, &mac, &ciphertext)
        .map_err(BacErrorReason::from)?;
    let mut response = ciphertext.to_vec();
    response.extend_from_slice(&tag);
    Ok(response)
}
#[test]
fn valid_mac_does_not_substitute_for_both_nonce_bindings() -> TestResult {
    for index in 0..16 {
        assert!(matches!(
            pending()?.finish(&response_with_nonce_mutation(index)?),
            Err(BacErrorReason::Nonce)
        ));
    }
    let pending = pending()?;
    let reflection = pending.command_data().to_vec();
    assert!(matches!(
        pending.finish(&reflection),
        Err(BacErrorReason::Nonce)
    ));
    Ok(())
}
#[test]
fn wrong_static_key_cannot_create_a_session() -> TestResult {
    let pending = BacPending::start(
        rmrtd_core::bac::BacStaticKeys::from_seed(&[0; 16])?,
        BacPolicy::Enabled,
        &bytes(CARD)?,
        &mut FixedRandom::new()?,
    )?;
    assert!(matches!(
        pending.finish(&bytes(RESPONSE)?),
        Err(BacErrorReason::Authentication)
    ));
    Ok(())
}
#[test]
fn rng_failure_in_either_draw_and_nonce_collision_abort() -> TestResult {
    for draw in [1, 2] {
        let mut rng = FixedRandom::new()?;
        rng.fail_at = Some(draw);
        assert!(matches!(
            BacPending::start(keys()?, BacPolicy::Enabled, &bytes(CARD)?, &mut rng),
            Err(BacErrorReason::Random)
        ));
        assert_eq!(rng.calls, draw);
    }
    let mut rng = FixedRandom::new()?;
    rng.bytes[..8].copy_from_slice(&bytes(CARD)?);
    assert!(matches!(
        BacPending::start(keys()?, BacPolicy::Enabled, &bytes(CARD)?, &mut rng),
        Err(BacErrorReason::Nonce)
    ));
    Ok(())
}
#[test]
fn invalid_challenge_and_disabled_policy_never_request_entropy() -> TestResult {
    let mut rng = FixedRandom::new()?;
    for size in [0, 7, 9, 40, 1024] {
        assert!(matches!(
            BacPending::start(keys()?, BacPolicy::Enabled, &vec![0; size], &mut rng),
            Err(BacErrorReason::Length)
        ));
    }
    assert!(matches!(
        BacPending::start(keys()?, BacPolicy::Disabled, &bytes(CARD)?, &mut rng),
        Err(BacErrorReason::Policy)
    ));
    assert_eq!(rng.calls, 0);
    Ok(())
}

#[test]
fn counter_nonce_lengths_are_exact_and_unsigned() -> TestResult {
    use rmrtd_core::bac::bac_initial_counter;
    for length in [0, 1, 7, 9, 16, 1024] {
        assert!(matches!(
            bac_initial_counter(&vec![0; length], &[0; 8]),
            Err(BacErrorReason::Length)
        ));
        assert!(matches!(
            bac_initial_counter(&[0; 8], &vec![0; length]),
            Err(BacErrorReason::Length)
        ));
    }
    let counter = bac_initial_counter(&[0xff; 8], &[0x80; 8])?;
    assert_eq!(
        counter.expose_secret(),
        &[0xff, 0xff, 0xff, 0xff, 0x80, 0x80, 0x80, 0x80]
    );
    Ok(())
}
