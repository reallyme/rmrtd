// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    CaCommandMode, CaErrorReason as R, CaKey, CaPolicy, CaSelection, Random, TestErrorReason,
    bytes, case, cases, parse,
};
use rmrtd_core::security::infos::{SecurityInfoRecord, SecurityInfos};
use rmrtd_crypto::{
    prime_groups::PrimeGroup,
    primitives::{
        DesParity, DigestAlgorithm, KdfSuite, KeyPurpose, SecretBytes, align_unsigned, derive_key,
        digest_parts, trim_leading_zeroes,
    },
};
use secrecy::ExposeSecret;
#[test]
fn every_supported_domain_suite_encoding_and_leading_zero_agrees() -> Result<(), TestErrorReason> {
    for row in cases()? {
        let key = parse(&row, CaCommandMode::At)?;
        assert_eq!(u32::from(key.suite().domain().id()), row.domain);
        assert_eq!(key.key_id(), Some(row.key_id));
        assert_eq!(key.received_dg14(), bytes(&row.dg14)?);
        assert!(!key.used_implicit_legacy());
        let prepared = key.start(&mut Random::new(bytes(&row.terminal_scalar)?))?;
        assert_eq!(prepared.public_value(), bytes(&row.terminal_public)?);
        assert_eq!(prepared.compressed_public_key(), bytes(&row.compressed)?);
        let g = match row.domain {
            0 => PrimeGroup::Rfc5114Dh1024_160,
            1 => PrimeGroup::Rfc5114Dh2048_224,
            2 => PrimeGroup::Rfc5114Dh2048_256,
            12 => PrimeGroup::NistP256,
            13 => PrimeGroup::BrainpoolP256r1,
            14 => PrimeGroup::BrainpoolP320r1,
            15 => PrimeGroup::NistP384,
            16 => PrimeGroup::BrainpoolP384r1,
            17 => PrimeGroup::BrainpoolP512r1,
            _ => PrimeGroup::NistP521,
        };
        let scalar = g.scalar(&bytes(&row.terminal_scalar)?)?;
        let chip = g.element(key.public_value())?;
        let shared = scalar.multiply(&chip)?.agreement_secret()?;
        assert_eq!(shared.expose_secret(), &bytes(&row.shared_secret)?);
        if row.id.ends_with("leading_zero") {
            assert_eq!(shared.expose_secret().first(), Some(&0));
        }
        let seed = SecretBytes::from_slice(shared.expose_secret())?;
        let suite = match row.suite {
            0 => KdfSuite::TripleDes,
            1 => KdfSuite::Aes128,
            2 => KdfSuite::Aes192,
            _ => KdfSuite::Aes256,
        };
        for (purpose, expected) in [
            (KeyPurpose::Encryption, &row.encryption),
            (KeyPurpose::Authentication, &row.authentication),
        ] {
            assert_eq!(
                derive_key(&seed, None, suite, purpose, DesParity::Odd)?.expose_secret(),
                bytes(expected)?
            );
        }
        if row.domain < 3 {
            assert_eq!(
                prepared.compressed_public_key(),
                digest_parts(
                    DigestAlgorithm::Sha1,
                    &[trim_leading_zeroes(&align_unsigned(
                        prepared.public_value(),
                        g.field_len()
                    )?)]
                )?
                .as_slice()
            );
        }
    }
    Ok(())
}
fn records(
    row: &super::Case,
    version: u8,
    info_id: Option<&[u8]>,
    key_id: Option<&[u8]>,
    include_info: bool,
) -> Result<Vec<u8>, TestErrorReason> {
    let mut entries = Vec::new();
    if include_info {
        entries.push(
            SecurityInfoRecord::new(&bytes(&row.oid)?, &[2, 1, version], info_id)
                .map_err(|_| TestErrorReason::Fixture)?,
        );
    }
    entries.push(
        SecurityInfoRecord::new(
            &[4, 0, 127, 0, 7, 2, 2, 1, if row.domain < 3 { 1 } else { 2 }],
            &bytes(&row.spki)?,
            key_id,
        )
        .map_err(|_| TestErrorReason::Fixture)?,
    );
    Ok(SecurityInfos::new(&entries)
        .map_err(|_| TestErrorReason::Fixture)?
        .encode_dg14()
        .map_err(|_| TestErrorReason::Fixture)?
        .to_vec())
}
#[test]
fn key_ids_versions_inference_and_legacy_policy_are_explicit() -> Result<(), TestErrorReason> {
    let row = case("d13_s1_named_ordinary")?;
    let oid = bytes(&row.oid)?;
    for id in [None, Some(0), Some(8)] {
        assert_eq!(
            CaKey::parse(
                &bytes(&row.dg14)?,
                CaSelection::new(&oid, id, CaCommandMode::At, CaPolicy::ModernOnly)?
            )
            .err(),
            Some(R::Metadata)
        );
    }
    assert_eq!(
        CaKey::parse(
            &records(&row, 2, Some(&[2, 1, 7]), Some(&[2, 1, 7]), true)?,
            CaSelection::new(&oid, Some(7), CaCommandMode::At, CaPolicy::ModernOnly)?
        )
        .err(),
        Some(R::Version)
    );
    let legacy = case("d13_s0_named_ordinary")?;
    let legacy_oid = bytes(&legacy.oid)?;
    let absent = records(&legacy, 1, None, Some(&[2, 1, 7]), false)?;
    assert_eq!(
        CaKey::parse(
            &absent,
            CaSelection::new(
                &legacy_oid,
                Some(7),
                CaCommandMode::Kat,
                CaPolicy::AllowReducedStrength
            )?
        )
        .err(),
        Some(R::Metadata)
    );
    let inferred = CaKey::parse(
        &absent,
        CaSelection::new(
            &legacy_oid,
            Some(7),
            CaCommandMode::Kat,
            CaPolicy::AllowReducedStrength,
        )?
        .allow_triple_des_key_inference()?,
    )?;
    assert!(inferred.used_implicit_legacy());
    assert_eq!(
        CaSelection::new(
            &legacy_oid,
            Some(7),
            CaCommandMode::Kat,
            CaPolicy::ModernOnly
        )?
        .allow_triple_des_key_inference()
        .err(),
        Some(R::Policy)
    );
    assert_eq!(
        CaKey::parse(
            &bytes(&legacy.dg14)?,
            CaSelection::new(
                &legacy_oid,
                Some(7),
                CaCommandMode::At,
                CaPolicy::ModernOnly
            )?
        )
        .err(),
        Some(R::Policy)
    );
    assert_eq!(
        CaKey::parse(
            &bytes(&row.dg14)?,
            CaSelection::new(&oid, Some(7), CaCommandMode::Kat, CaPolicy::ModernOnly)?
        )
        .err(),
        Some(R::Policy)
    );
    let zero = records(&row, 1, Some(&[2, 1, 0]), Some(&[2, 1, 0]), true)?;
    assert!(
        CaKey::parse(
            &zero,
            CaSelection::new(&oid, Some(0), CaCommandMode::At, CaPolicy::ModernOnly)?
        )
        .is_ok()
    );
    assert_eq!(
        CaKey::parse(
            &zero,
            CaSelection::new(&oid, None, CaCommandMode::At, CaPolicy::ModernOnly)?
        )
        .err(),
        Some(R::Metadata)
    );
    Ok(())
}
#[test]
fn truncation_oversize_invalid_points_and_reflection_fail_closed() -> Result<(), TestErrorReason> {
    let row = case("d13_s1_named_ordinary")?;
    let raw = bytes(&row.dg14)?;
    let oid = bytes(&row.oid)?;
    for end in 0..raw.len() {
        assert!(
            CaKey::parse(
                &raw[..end],
                CaSelection::new(&oid, Some(7), CaCommandMode::At, CaPolicy::ModernOnly)?
            )
            .is_err()
        );
    }
    assert_eq!(
        CaKey::parse(
            &vec![0; 16393],
            CaSelection::new(&oid, Some(7), CaCommandMode::At, CaPolicy::ModernOnly)?
        )
        .err(),
        Some(R::Size)
    );
    let mut trailing = raw.clone();
    trailing.push(0);
    assert!(
        CaKey::parse(
            &trailing,
            CaSelection::new(&oid, Some(7), CaCommandMode::At, CaPolicy::ModernOnly)?
        )
        .is_err()
    );
    let key = parse(&row, CaCommandMode::At)?;
    let mut reflected = bytes(&row.terminal_scalar)?;
    *reflected.last_mut().ok_or(TestErrorReason::Fixture)? = 3;
    assert_eq!(
        key.start(&mut Random::new(reflected)).err(),
        Some(R::Reflection)
    );
    let mut rng = Random::new(vec![0; 32]);
    assert_eq!(key.start(&mut rng).err(), Some(R::Random));
    assert_eq!(rng.calls, 128);
    let mut rng = Random::new(vec![1; 32]);
    rng.fail = true;
    assert_eq!(key.start(&mut rng).err(), Some(R::Random));
    let mut invalid = bytes(&row.spki)?;
    *invalid.last_mut().ok_or(TestErrorReason::Fixture)? ^= 1;
    let entries = [
        SecurityInfoRecord::new(&oid, &[2, 1, 1], Some(&[2, 1, 7]))
            .map_err(|_| TestErrorReason::Fixture)?,
        SecurityInfoRecord::new(&[4, 0, 127, 0, 7, 2, 2, 1, 2], &invalid, Some(&[2, 1, 7]))
            .map_err(|_| TestErrorReason::Fixture)?,
    ];
    let dg14 = SecurityInfos::new(&entries)
        .map_err(|_| TestErrorReason::Fixture)?
        .encode_dg14()
        .map_err(|_| TestErrorReason::Fixture)?;
    assert!(
        CaKey::parse(
            &dg14,
            CaSelection::new(&oid, Some(7), CaCommandMode::At, CaPolicy::ModernOnly)?
        )
        .is_err()
    );
    Ok(())
}
#[test]
fn pkcs3_length_x942_cofactor_and_explicit_capability_limits_are_checked()
-> Result<(), TestErrorReason> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Corpus {
        schema_version: u8,
        data_class: String,
        cases: Vec<Parameter>,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Parameter {
        id: String,
        oid: String,
        dg14: String,
        expected: String,
    }
    let corpus: Corpus = serde_json::from_str(include_str!(
        "../../../../vectors/chip_authentication/parameter_cases.json"
    ))
    .map_err(|_| TestErrorReason::Fixture)?;
    assert_eq!(corpus.schema_version, 1);
    assert_eq!(corpus.data_class, "public_synthetic_ca_parameters");
    assert_eq!(corpus.cases.len(), 25);
    for case in corpus.cases {
        let result = CaKey::parse(
            &bytes(&case.dg14)?,
            CaSelection::new(
                &bytes(&case.oid)?,
                Some(7),
                CaCommandMode::At,
                CaPolicy::AllowReducedStrength,
            )?,
        );
        match case.expected.as_str() {
            "accepted" => assert!(result.is_ok(), "{}", case.id),
            "metadata" => assert_eq!(result.err(), Some(R::Metadata), "{}", case.id),
            "key" => assert_eq!(result.err(), Some(R::Key), "{}", case.id),
            "domain" => assert_eq!(result.err(), Some(R::Domain), "{}", case.id),
            _ => return Err(TestErrorReason::Fixture),
        }
    }
    Ok(())
}
#[test]
fn duplicate_key_identifiers_and_conflicting_versions_are_not_first_match_selection()
-> Result<(), TestErrorReason> {
    let row = case("d13_s1_named_ordinary")?;
    let other = case("d12_s1_named_ordinary")?;
    let oid = bytes(&row.oid)?;
    for id in [None, Some(&[2, 1, 7][..])] {
        let entries = [
            SecurityInfoRecord::new(&oid, &[2, 1, 1], id).map_err(|_| TestErrorReason::Fixture)?,
            SecurityInfoRecord::new(&[4, 0, 127, 0, 7, 2, 2, 1, 2], &bytes(&row.spki)?, id)
                .map_err(|_| TestErrorReason::Fixture)?,
            SecurityInfoRecord::new(&[4, 0, 127, 0, 7, 2, 2, 1, 2], &bytes(&other.spki)?, id)
                .map_err(|_| TestErrorReason::Fixture)?,
        ];
        let raw = raw_entries(&entries)?;
        assert_eq!(
            CaKey::parse(
                &raw,
                CaSelection::new(&oid, Some(7), CaCommandMode::At, CaPolicy::ModernOnly)?
            )
            .err(),
            Some(R::Ambiguous)
        );
    }
    let entries = [
        SecurityInfoRecord::new(&oid, &[2, 1, 1], Some(&[2, 1, 7]))
            .map_err(|_| TestErrorReason::Fixture)?,
        SecurityInfoRecord::new(&oid, &[2, 1, 2], Some(&[2, 1, 7]))
            .map_err(|_| TestErrorReason::Fixture)?,
        SecurityInfoRecord::new(
            &[4, 0, 127, 0, 7, 2, 2, 1, 2],
            &bytes(&row.spki)?,
            Some(&[2, 1, 7]),
        )
        .map_err(|_| TestErrorReason::Fixture)?,
    ];
    let raw = raw_entries(&entries)?;
    assert_eq!(
        CaKey::parse(
            &raw,
            CaSelection::new(&oid, Some(7), CaCommandMode::At, CaPolicy::ModernOnly)?
        )
        .err(),
        Some(R::Ambiguous)
    );
    Ok(())
}

fn raw_entries(entries: &[SecurityInfoRecord]) -> Result<Vec<u8>, TestErrorReason> {
    use rmrtd_core::parsing::asn1::{Tag, TagClass, TagForm, encode_value};
    let mut body = Vec::new();
    for entry in entries {
        body.extend_from_slice(entry.raw());
    }
    let set = encode_value(
        Tag::new(TagClass::Universal, 17, TagForm::Constructed)
            .map_err(|_| TestErrorReason::Fixture)?,
        &body,
    )
    .map_err(|_| TestErrorReason::Fixture)?;
    let tag = Tag::new(TagClass::Application, 14, TagForm::Constructed)
        .map_err(|_| TestErrorReason::Fixture)?;
    Ok(encode_value(tag, &set)
        .map_err(|_| TestErrorReason::Fixture)?
        .to_vec())
}
#[test]
fn both_ec_point_signs_have_the_same_fixed_width_agreement_secret() -> Result<(), TestErrorReason> {
    for row in super::sign_equivalences()? {
        let id = format!("d{}_s1_named_ordinary", row.domain);
        let key = parse(&case(&id)?, CaCommandMode::At)?;
        let group = match row.domain {
            12 => PrimeGroup::NistP256,
            13 => PrimeGroup::BrainpoolP256r1,
            14 => PrimeGroup::BrainpoolP320r1,
            15 => PrimeGroup::NistP384,
            16 => PrimeGroup::BrainpoolP384r1,
            17 => PrimeGroup::BrainpoolP512r1,
            18 => PrimeGroup::NistP521,
            _ => return Err(TestErrorReason::Fixture),
        };
        let left = key.start(&mut Random::new(bytes(&row.scalar)?))?;
        let right = key.start(&mut Random::new(bytes(&row.negative_scalar)?))?;
        assert_eq!(left.public_value(), bytes(&row.public)?);
        assert_eq!(right.public_value(), bytes(&row.negative_public)?);
        assert_ne!(left.public_value(), right.public_value());
        assert_eq!(left.compressed_public_key(), right.compressed_public_key());
        assert_eq!(left.compressed_public_key(), bytes(&row.compressed)?);
        let chip = group.element(key.public_value())?;
        for private in [&row.scalar, &row.negative_scalar] {
            let shared = group
                .scalar(&bytes(private)?)?
                .multiply(&chip)?
                .agreement_secret()?;
            assert_eq!(shared.expose_secret(), &bytes(&row.shared)?);
        }
    }
    Ok(())
}
#[test]
fn noncanonical_security_info_set_order_is_rejected() -> Result<(), TestErrorReason> {
    let row = case("d13_s1_named_ordinary")?;
    let oid = bytes(&row.oid)?;
    let info = SecurityInfoRecord::new(&oid, &[2, 1, 1], Some(&[2, 1, 7]))
        .map_err(|_| TestErrorReason::Fixture)?;
    let key = SecurityInfoRecord::new(
        &[4, 0, 127, 0, 7, 2, 2, 1, 2],
        &bytes(&row.spki)?,
        Some(&[2, 1, 7]),
    )
    .map_err(|_| TestErrorReason::Fixture)?;
    assert!(key.raw() > info.raw());
    let raw = raw_entries(&[key, info])?;
    assert_eq!(
        CaKey::parse(
            &raw,
            CaSelection::new(&oid, Some(7), CaCommandMode::At, CaPolicy::ModernOnly)?
        )
        .err(),
        Some(R::Metadata)
    );
    Ok(())
}
#[test]
fn unsupported_advertised_ca_mechanisms_block_implicit_legacy_selection()
-> Result<(), TestErrorReason> {
    let row = case("d13_s0_named_ordinary")?;
    let legacy = bytes(&row.oid)?;
    for suffix in [&[2, 5][..], &[9, 1][..], &[][..]] {
        let mut future = vec![4, 0, 127, 0, 7, 2, 2, 3];
        future.extend_from_slice(suffix);
        let advertised = SecurityInfoRecord::new(&future, &[2, 1, 1], Some(&[2, 1, 7]))
            .map_err(|_| TestErrorReason::Fixture)?;
        let key = SecurityInfoRecord::new(
            &[4, 0, 127, 0, 7, 2, 2, 1, 2],
            &bytes(&row.spki)?,
            Some(&[2, 1, 7]),
        )
        .map_err(|_| TestErrorReason::Fixture)?;
        let dg14 = SecurityInfos::new(&[advertised, key])
            .map_err(|_| TestErrorReason::Fixture)?
            .encode_dg14()
            .map_err(|_| TestErrorReason::Fixture)?;
        assert_eq!(
            CaKey::parse(
                &dg14,
                CaSelection::new(
                    &legacy,
                    Some(7),
                    CaCommandMode::At,
                    CaPolicy::AllowReducedStrength
                )?
                .allow_triple_des_key_inference()?
            )
            .err(),
            Some(R::Metadata)
        );
    }
    Ok(())
}
