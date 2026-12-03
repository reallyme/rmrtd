// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_crypto::primitives::{
    DesParity, DigestAlgorithm as Digest, KdfSuite, KeyPurpose, PrimitiveErrorReason as Reason,
    SecretBytes, SeedLength, derive_key, digest_parts, key_seed,
};
fn hex(raw: &str) -> Result<Vec<u8>, Reason> {
    hex::decode(raw).map_err(|_| Reason::Length)
}
#[test]
fn published_icao_bac_kdf_known_answers() -> Result<(), Reason> {
    let seed = SecretBytes::from_slice(&hex("239ab9cb282daf66231dc5a4df6bfbae")?)?;
    for (purpose, expected) in [
        (
            KeyPurpose::Encryption,
            "ab94fdecf2674fdfb9b391f85d7f76f2ab94fdecf2674fdf",
        ),
        (
            KeyPurpose::Authentication,
            "7962d9ece03d1acd4c76089dce1315437962d9ece03d1acd",
        ),
    ] {
        let key = derive_key(&seed, None, KdfSuite::TripleDes, purpose, DesParity::Odd)?;
        assert_eq!(key.suite(), KdfSuite::TripleDes);
        assert_eq!(key.expose_secret(), hex(expected)?);
        assert!(key.expose_secret().iter().all(|b| b.count_ones() % 2 == 1));
    }
    Ok(())
}
#[test]
fn mrz_seed_literal_matches_doc_9303_worked_example() -> Result<(), Reason> {
    let seed = key_seed(
        b"L898902C<369080619406236",
        Digest::Sha1,
        SeedLength::Truncated16,
    )?;
    assert_eq!(
        seed.expose_secret(),
        hex("239ab9cb282daf66231dc5a4df6bfbae")?
    );
    Ok(())
}
#[test]
fn digest_and_aes_key_answers_are_independently_fixed() -> Result<(), Reason> {
    let seed = SecretBytes::from_slice(b"synthetic seed")?;
    for (suite, length, expected) in [
        (KdfSuite::Aes128, 16, "f8c717a850ce17c7cee460e5a7ab13ed"),
        (
            KdfSuite::Aes192,
            24,
            "e270818e84dc2220f8928731a7079b5bce0936aece224434",
        ),
        (
            KdfSuite::Aes256,
            32,
            "e270818e84dc2220f8928731a7079b5bce0936aece224434785dddd285d38d6a",
        ),
    ] {
        let key = derive_key(
            &seed,
            None,
            suite,
            KeyPurpose::Encryption,
            DesParity::Preserve,
        )?;
        assert_eq!(key.expose_secret().len(), length);
        assert_eq!(key.expose_secret(), hex(expected)?);
    }
    assert_eq!(
        digest_parts(Digest::Sha256, &[b"a", b"bc"])?.as_slice(),
        hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")?
    );
    assert_eq!(
        digest_parts(Digest::Sha1, &[b"abc"])?.as_slice(),
        hex("a9993e364706816aba3e25717850c26c9cd0d89d")?
    );
    Ok(())
}
#[test]
fn nonce_and_purpose_are_bound_and_secret_owners_redact() -> Result<(), Reason> {
    let seed = SecretBytes::from_slice(b"synthetic")?;
    let nonce = SecretBytes::from_slice(b"nonce")?;
    let plain = derive_key(
        &seed,
        None,
        KdfSuite::Aes128,
        KeyPurpose::Password,
        DesParity::Odd,
    )?;
    let mixed = derive_key(
        &seed,
        Some(&nonce),
        KdfSuite::Aes128,
        KeyPurpose::Password,
        DesParity::Odd,
    )?;
    assert_ne!(plain.expose_secret(), mixed.expose_secret());
    assert!(format!("{seed:?} {mixed:?}").contains("[REDACTED]"));
    fn erasing<T: zeroize::ZeroizeOnDrop>() {}
    erasing::<SecretBytes>();
    erasing::<rmrtd_crypto::primitives::DerivedKey>();
    assert!(matches!(
        derive_key(
            &SecretBytes::from_slice(&[])?,
            None,
            KdfSuite::Aes128,
            KeyPurpose::Encryption,
            DesParity::Preserve
        ),
        Err(Reason::Length)
    ));
    Ok(())
}
