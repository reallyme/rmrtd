// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{TestErrorReason, TestResult, bytes, case};
use rmrtd_core::pace::{
    PaceCommand, PaceErrorReason as Reason, PaceKeyReference, PaceKeySpec, PaceKeySpecError,
    PaceParameterReference, PacePasswordPolicy, PacePolicy, PaceSecretKeyAlgorithm,
    PaceSecretKeySpec, PaceStaticKey, PaceSuite,
};
use rmrtd_core::security::infos::StandardDomain;

#[test]
fn mrz_uses_full_hash_and_exact_field_semantics() -> TestResult {
    let key = PaceKeySpec::create_mrz_key("T22000129", "640812", "101031")?;
    assert_eq!(
        key.key(),
        bytes("7e2d2a41c74ea0b38cd36f863939bfa8e9032aad")?
    );
    for length in [0, 16, 19, 21, 64, 65] {
        assert!(matches!(
            PaceKeySpec::create_mrz_key_from_seed(&vec![1; length]),
            Err(PaceKeySpecError::InvalidKeyMaterial(_))
        ));
    }
    let exact = PaceKeySpec::create_mrz_key("AB<<123<<", "010101", "260101")?;
    let keyboard = PaceKeySpec::create_mrz_key_from_keyboard("AB<<123<<", "010101", "260101")?;
    assert_eq!(exact.key(), keyboard.key());
    assert!(PaceKeySpec::create_mrz_key(" AB123 ", "010101", "260101").is_err());
    assert!(PaceKeySpec::create_mrz_key_from_keyboard(" AB123 ", "010101", "260101").is_ok());
    for (number, birth, expiry) in [
        ("abc", "010101", "260101"),
        ("A", "ABCDEF", "260101"),
        ("A", "010101", "26 101"),
        ("<", "010101", "260101"),
        ("", "010101", "260101"),
    ] {
        assert!(matches!(
            PaceKeySpec::create_mrz_key(number, birth, expiry),
            Err(PaceKeySpecError::InvalidKeyMaterial(_))
        ));
    }
    Ok(())
}

#[test]
fn assigned_latin1_characters_round_trip_without_utf8_substitution() -> TestResult {
    for reference in [
        PaceKeyReference::Can,
        PaceKeyReference::Pin,
        PaceKeyReference::Puk,
    ] {
        for byte in u8::MIN..=u8::MAX {
            let assigned = !matches!(byte, 0..=0x1f | 0x7f..=0x9f);
            let value = char::from(byte).to_string();
            let result = PaceKeySpec::from_text(&value, reference);
            assert_eq!(result.is_ok(), assigned);
            if let Ok(key) = result {
                assert_eq!(key.key(), &[byte]);
            }
            assert_eq!(PaceKeySpec::new(&[byte], reference).is_ok(), assigned);
        }
        assert!(matches!(
            PaceKeySpec::from_text("\u{100}", reference),
            Err(PaceKeySpecError::InvalidKeyMaterial(_))
        ));
        assert_eq!(
            PaceKeySpec::from_text(&"é".repeat(64), reference)?.key(),
            &[0xe9; 64]
        );
        assert!(PaceKeySpec::from_text(&"é".repeat(65), reference).is_err());
        assert!(PaceKeySpec::new(&[0x41; 65], reference).is_err());
    }
    assert_eq!(
        PaceKeySpec::create_can_key("É123ÿ")?.key(),
        &[0xc9, 0x31, 0x32, 0x33, 0xff]
    );
    assert!(matches!(
        PaceKeySpec::new(b"ABC", PaceKeyReference::No),
        Err(PaceKeySpecError::InvalidKeyReference(_))
    ));
    assert!(matches!(
        PaceKeySpec::from_text("ABC", PaceKeyReference::Mrz),
        Err(PaceKeySpecError::InvalidKeyReference(_))
    ));
    Ok(())
}

#[test]
fn all_four_password_kdf_profiles_match_independent_hash_answers() -> TestResult {
    let domain = StandardDomain::from_id(13).map_err(|_| TestErrorReason::Fixture)?;
    let password = PaceKeySpec::create_can_key("123456")?;
    for (code, expected) in [
        (1, "581568cda83d64209dcdb9570232610e581568cda83d6420"),
        (2, "591468cda83d65219cccb8560233600f"),
        (3, "8df3278fb32026e66277357fcd6c826dbeb3de32088b2531"),
        (
            4,
            "8df3278fb32026e66277357fcd6c826dbeb3de32088b2531757d753940185923",
        ),
    ] {
        let suite = PaceSuite::new(
            &[4, 0, 127, 0, 7, 2, 2, 4, 2, code],
            domain,
            PacePolicy::AllowReducedStrength,
        )?;
        let key = PaceStaticKey::derive(suite, &password, PacePasswordPolicy::MrzOrCan)?;
        assert_eq!(key.expose_secret(), bytes(expected)?);
        if code == 1 {
            assert_eq!(
                PaceSuite::new(suite.oid_value(), domain, PacePolicy::ModernOnly),
                Err(Reason::Policy)
            );
        }
    }
    Ok(())
}

#[test]
fn extended_password_references_require_explicit_policy_and_are_encoded_exactly() -> TestResult {
    let suite = case("icao_g1")?.suite()?;
    for (reference, wire) in [(PaceKeyReference::Pin, 3), (PaceKeyReference::Puk, 4)] {
        let key = PaceKeySpec::new(b"123456", reference)?;
        assert_eq!(
            PaceStaticKey::derive(suite, &key, PacePasswordPolicy::MrzOrCan).err(),
            Some(Reason::Policy)
        );
        let derived = PaceStaticKey::derive(suite, &key, PacePasswordPolicy::BsiExtended)?;
        let command = PaceCommand::select(
            suite,
            derived.key_reference(),
            PaceParameterReference::Include,
        )?;
        assert_eq!(
            command.encoded(),
            [
                bytes("0022c1a412800a04007f000702020402028301")?,
                vec![wire],
                bytes("84010d")?
            ]
            .concat()
        );
    }
    Ok(())
}

#[test]
fn derived_keys_have_exact_algorithm_width_and_checked_range_boundaries() -> TestResult {
    let suite = case("icao_g1")?.suite()?;
    let key = bytes("591468cda83d65219cccb8560233600f")?;
    let prederived =
        PaceSecretKeySpec::new(&key, PaceSecretKeyAlgorithm::Aes, PaceKeyReference::Can)?;
    assert_eq!(
        PaceStaticKey::from_derived(suite, prederived, PacePasswordPolicy::MrzOrCan)?
            .expose_secret(),
        key
    );
    for length in [0, 1, 15, 17, 23, 25, 31, 33, 65] {
        assert!(
            PaceSecretKeySpec::new(
                &vec![1; length],
                PaceSecretKeyAlgorithm::Aes,
                PaceKeyReference::Can
            )
            .is_err()
        );
    }
    for (offset, length) in [(usize::MAX, 1), (1, usize::MAX), (0, 0), (17, 16)] {
        assert!(
            PaceSecretKeySpec::new_with_range(
                &key,
                offset,
                length,
                PaceSecretKeyAlgorithm::Aes,
                PaceKeyReference::Can
            )
            .is_err()
        );
    }
    assert!(
        PaceSecretKeySpec::new(&[1; 16], PaceSecretKeyAlgorithm::Aes, PaceKeyReference::No)
            .is_err()
    );
    let wrong = PaceSecretKeySpec::new(
        &[1; 16],
        PaceSecretKeyAlgorithm::DesEde,
        PaceKeyReference::Can,
    )?;
    assert_eq!(
        PaceStaticKey::from_derived(suite, wrong, PacePasswordPolicy::MrzOrCan).err(),
        Some(Reason::Protocol)
    );
    Ok(())
}
