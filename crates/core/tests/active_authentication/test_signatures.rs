// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    AaKey, AaPolicy, AaResponse, SoftwareAaCrypto, TestErrorReason, bytes, case, cases, parse,
    response,
};
use rmrtd_core::active_authentication::{
    AaErrorReason as R, AaNonce, AuthenticatedAaKey, PendingAaChallenge, SignatureVerifiedAa,
    VerifiedAa,
};
use rmrtd_crypto::active_authentication::AaCryptoProvider;
use rmrtd_crypto::primitives::{DigestAlgorithm, PrimitiveErrorReason};

fn exercise(provider: &impl AaCryptoProvider, portable: bool) -> Result<(), TestErrorReason> {
    let mut count = 0;
    for row in cases()?.into_iter().filter(|row| !portable || row.portable) {
        let key = parse(&row, provider);
        if !row.valid && row.kind == "ec" {
            assert_eq!(
                key.err().map(|e| match e {
                    TestErrorReason::Aa(reason) => Some(reason),
                    _ => None,
                }),
                Some(Some(R::Policy))
            );
            continue;
        }
        let key = key?;
        assert_eq!(key.parameters().bits(), row.bits);
        let response = response(&row)?;
        let verified = key.verify_response(&response, provider);
        if row.valid {
            let result = verified?;
            let hash = match row.digest.as_str() {
                "sha1" => DigestAlgorithm::Sha1,
                "sha224" => DigestAlgorithm::Sha224,
                "sha256" => DigestAlgorithm::Sha256,
                "sha384" => DigestAlgorithm::Sha384,
                "sha512" => DigestAlgorithm::Sha512,
                _ => return Err(TestErrorReason::Fixture),
            };
            assert_eq!(result.digest(), hash);
            assert_eq!(result.nonce().bytes(), bytes(&row.nonce)?);
            let mut nonce = bytes(&row.nonce)?;
            nonce[0] ^= 1;
            let wrong = AaResponse::new(&nonce, response.signature())?;
            assert!(matches!(
                key.verify_response(&wrong, provider).err(),
                Some(R::Signature | R::Primitive(PrimitiveErrorReason::Verification))
            ));
        } else {
            assert_eq!(verified.err(), Some(R::Signature));
        }
        count += 1;
    }
    assert!(count >= 100);
    Ok(())
}
#[test]
fn portable_independent_rsa_and_seven_curve_ecdsa_answers() -> Result<(), TestErrorReason> {
    exercise(&SoftwareAaCrypto, true)
}
#[cfg(feature = "host-crypto")]
#[test]
fn host_independent_nine_curve_all_hash_matrix() -> Result<(), TestErrorReason> {
    exercise(&rmrtd_crypto::active_authentication::HostAaCrypto, false)
}
#[test]
fn owned_evidence_and_authority_states_erase_on_drop() {
    fn erases<T: zeroize::ZeroizeOnDrop>() {}
    erases::<AaKey>();
    erases::<AaNonce>();
    erases::<AaResponse>();
    erases::<SignatureVerifiedAa>();
    erases::<AuthenticatedAaKey>();
    erases::<PendingAaChallenge>();
    erases::<VerifiedAa>();
}

#[test]
fn complementary_ecdsa_s_representatives_are_valid_without_a_low_s_policy()
-> Result<(), TestErrorReason> {
    let rows: Vec<super::Case> = serde_json::from_str(include_str!(
        "../../../../vectors/active_authentication/ecdsa_edges.json"
    ))
    .map_err(|_| TestErrorReason::Fixture)?;
    assert_eq!(rows.len(), 22);
    for row in rows {
        if row.portable {
            parse(&row, &SoftwareAaCrypto)?.verify_response(&response(&row)?, &SoftwareAaCrypto)?;
        }
        #[cfg(feature = "host-crypto")]
        parse(&row, &rmrtd_crypto::active_authentication::HostAaCrypto)?.verify_response(
            &response(&row)?,
            &rmrtd_crypto::active_authentication::HostAaCrypto,
        )?;
    }
    Ok(())
}
#[test]
fn strict_lengths_policy_and_exact_dg15_framing() -> Result<(), TestErrorReason> {
    let row = case("rsa_2048_sha256_b4")?;
    let dg15 = bytes(&row.dg15)?;
    let nonce = bytes(&row.nonce)?;
    let signature = bytes(&row.signature)?;
    let key = parse(&row, &SoftwareAaCrypto)?;
    for length in [0, 1, 7, 9, 32] {
        assert_eq!(AaNonce::from_slice(&vec![0; length]).err(), Some(R::Length));
    }
    for length in [0, 1025] {
        assert_eq!(
            AaResponse::new(&nonce, &vec![0; length]).err(),
            Some(R::Length)
        );
    }
    for length in [1, 255, 257, 1024] {
        assert_eq!(
            key.verify_response(
                &AaResponse::new(&nonce, &vec![0; length])?,
                &SoftwareAaCrypto
            )
            .err(),
            Some(R::Length)
        );
    }
    for end in 0..dg15.len() {
        assert!(AaKey::parse(&dg15[..end], None, AaPolicy::ModernOnly, &SoftwareAaCrypto).is_err());
    }
    let mut trailing = dg15.clone();
    trailing.push(0);
    assert_eq!(
        AaKey::parse(&trailing, None, AaPolicy::ModernOnly, &SoftwareAaCrypto).err(),
        Some(R::Structure)
    );
    assert_eq!(
        AaKey::parse(
            &vec![0; 4105],
            None,
            AaPolicy::ModernOnly,
            &SoftwareAaCrypto
        )
        .err(),
        Some(R::Size)
    );
    let weak = case("rsa_1024_sha256_b6")?;
    assert_eq!(
        AaKey::parse(
            &bytes(&weak.dg15)?,
            None,
            AaPolicy::ModernOnly,
            &SoftwareAaCrypto
        )
        .err(),
        Some(R::Policy)
    );
    let modern = AaKey::parse(&dg15, None, AaPolicy::ModernOnly, &SoftwareAaCrypto)?;
    modern.verify_response(&AaResponse::new(&nonce, &signature)?, &SoftwareAaCrypto)?;
    let sha1 = case("rsa_2048_sha1_b4")?;
    assert_eq!(
        modern
            .verify_response(&response(&sha1)?, &SoftwareAaCrypto)
            .err(),
        Some(R::Policy)
    );
    Ok(())
}
#[test]
fn ec_requires_signed_metadata_and_plain_signature() -> Result<(), TestErrorReason> {
    let row = case("ec_prime256v1_sha256_named")?;
    let dg15 = bytes(&row.dg15)?;
    let dg14 = bytes(row.dg14.as_deref().ok_or(TestErrorReason::Fixture)?)?;
    assert_eq!(
        AaKey::parse(&dg15, None, AaPolicy::ModernOnly, &SoftwareAaCrypto).err(),
        Some(R::Metadata)
    );
    let key = parse(&row, &SoftwareAaCrypto)?;
    let der = bytes(&row.representative)?;
    assert_eq!(
        key.verify_response(
            &AaResponse::new(&bytes(&row.nonce)?, &der)?,
            &SoftwareAaCrypto
        )
        .err(),
        Some(R::Length)
    );
    for end in 0..dg14.len() {
        assert_eq!(
            AaKey::parse(
                &dg15,
                Some(&dg14[..end]),
                AaPolicy::ModernOnly,
                &SoftwareAaCrypto
            )
            .err(),
            Some(R::Metadata)
        );
    }
    let mut point = dg15.clone();
    let last = point.last_mut().ok_or(TestErrorReason::Fixture)?;
    *last ^= 1;
    assert_eq!(
        AaKey::parse(&point, Some(&dg14), AaPolicy::ModernOnly, &SoftwareAaCrypto).err(),
        Some(R::Primitive(PrimitiveErrorReason::Point))
    );
    // The portable provider reports SHA-224 capability explicitly.
    let sha224 = case("ec_prime256v1_sha224_named")?;
    let key = parse(&sha224, &SoftwareAaCrypto)?;
    assert_eq!(
        key.verify_response(&response(&sha224)?, &SoftwareAaCrypto)
            .err(),
        Some(R::Primitive(PrimitiveErrorReason::Unsupported))
    );
    Ok(())
}
