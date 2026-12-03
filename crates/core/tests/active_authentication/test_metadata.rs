// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{AaKey, AaPolicy, AaResponse, SoftwareAaCrypto, TestErrorReason, bytes, case, parse};
use rmrtd_core::active_authentication::AaErrorReason as R;
use rmrtd_crypto::primitives::PrimitiveErrorReason;

#[test]
fn conflicting_duplicate_forbidden_and_oversized_hash_metadata_is_rejected()
-> Result<(), TestErrorReason> {
    let row = case("ec_prime256v1_sha256_named")?;
    let dg15 = bytes(&row.dg15)?;
    let dg14 = bytes(row.dg14.as_deref().ok_or(TestErrorReason::Fixture)?)?;
    for (code, reason) in [
        (1, R::Policy),
        (5, R::Policy),
        (6, R::Policy),
        (7, R::Metadata),
    ] {
        let mut metadata = dg14.clone();
        *metadata.last_mut().ok_or(TestErrorReason::Fixture)? = code;
        assert_eq!(
            AaKey::parse(
                &dg15,
                Some(&metadata),
                AaPolicy::ModernOnly,
                &SoftwareAaCrypto
            )
            .err(),
            Some(reason)
        );
    }
    let mut version = dg14.clone();
    let index = version
        .windows(3)
        .position(|value| value == [2, 1, 1])
        .and_then(|value| value.checked_add(2))
        .ok_or(TestErrorReason::Fixture)?;
    version[index] = 2;
    assert_eq!(
        AaKey::parse(
            &dg15,
            Some(&version),
            AaPolicy::ModernOnly,
            &SoftwareAaCrypto
        )
        .err(),
        Some(R::Metadata)
    );
    let entry = dg14.get(4..).ok_or(TestErrorReason::Fixture)?;
    let length = entry.len().checked_mul(2).ok_or(TestErrorReason::Fixture)?;
    let duplicate = [
        &[
            0x6e,
            u8::try_from(length.checked_add(2).ok_or(TestErrorReason::Fixture)?)
                .map_err(|_| TestErrorReason::Fixture)?,
            0x31,
            u8::try_from(length).map_err(|_| TestErrorReason::Fixture)?,
        ][..],
        entry,
        entry,
    ]
    .concat();
    assert!(
        AaKey::parse(
            &dg15,
            Some(&duplicate),
            AaPolicy::ModernOnly,
            &SoftwareAaCrypto
        )
        .is_ok()
    );
    let mut conflicting = duplicate;
    *conflicting.last_mut().ok_or(TestErrorReason::Fixture)? = 4;
    assert_eq!(
        AaKey::parse(
            &dg15,
            Some(&conflicting),
            AaPolicy::ModernOnly,
            &SoftwareAaCrypto
        )
        .err(),
        Some(R::Metadata)
    );
    let rsa = case("rsa_2048_sha256_b4")?;
    assert_eq!(
        AaKey::parse(
            &bytes(&rsa.dg15)?,
            Some(&dg14),
            AaPolicy::ModernOnly,
            &SoftwareAaCrypto
        )
        .err(),
        Some(R::Metadata)
    );
    Ok(())
}
#[test]
fn fixed_width_ecdsa_zero_and_out_of_range_components_are_rejected() -> Result<(), TestErrorReason>
{
    let row = case("ec_prime256v1_sha256_named")?;
    let key = parse(&row, &SoftwareAaCrypto)?;
    let nonce = bytes(&row.nonce)?;
    let valid = bytes(&row.signature)?;
    for (start, end) in [(0, 32), (32, 64), (0, 64)] {
        for fill in [0, 255] {
            let mut signature = valid.clone();
            signature[start..end].fill(fill);
            assert_eq!(
                key.verify_response(&AaResponse::new(&nonce, &signature)?, &SoftwareAaCrypto)
                    .err(),
                Some(R::Primitive(PrimitiveErrorReason::Verification))
            );
        }
    }
    Ok(())
}
#[test]
fn maximum_supported_rsa_dg15_owner_preserves_exact_spki() -> Result<(), TestErrorReason> {
    let row = case("rsa_8192_sha512_b4")?;
    let raw = bytes(&row.dg15)?;
    let validation = rmrtd_core::dg::dg15::validate_dg15_with_provider(&raw, &SoftwareAaCrypto)
        .map_err(|_| TestErrorReason::Fixture)?;
    let key = parse(&row, &SoftwareAaCrypto)?;
    assert_eq!(key.received_dg15(), raw);
    assert_eq!(
        validation
            .active_auth_public_key_der
            .as_ref()
            .ok_or(TestErrorReason::Fixture)?
            .as_slice(),
        key.public_key()?.raw()
    );
    Ok(())
}
