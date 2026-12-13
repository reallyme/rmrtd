// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{TestResult, bytes, key, keys};
use rmrtd_core::bac::{
    BacAlgorithm, BacKey, BacKeyError, BacKeySpec, BacStaticKeys, MAX_BAC_DOCUMENT_NUMBER_BYTES,
};
use rmrtd_core::errors::ErrorReason;

#[test]
fn appendix_d_mrz_seed_and_static_keys() -> TestResult {
    let key = key()?;
    assert_eq!(key.algorithm_id(), BacAlgorithm::TripleDes);
    assert_eq!(BacKeySpec::algorithm(&key), "BAC");
    assert_eq!(BacKeySpec::document_number(&key), "L898902C<");
    assert_eq!(BacKeySpec::date_of_birth(&key), "690806");
    assert_eq!(BacKeySpec::date_of_expiry(&key), "940623");
    assert_eq!(
        &*key.key_seed()?,
        bytes("239ab9cb282daf66231dc5a4df6bfbae")?
    );
    let keys = keys()?;
    assert_eq!(
        keys.encryption_key(),
        bytes("ab94fdecf2674fdfb9b391f85d7f76f2ab94fdecf2674fdf")?
    );
    assert_eq!(
        keys.authentication_key(),
        bytes("7962d9ece03d1acd4c76089dce1315437962d9ece03d1acd")?
    );
    assert!(
        keys.encryption_key()
            .iter()
            .chain(keys.authentication_key())
            .all(|b| b.count_ones() % 2 == 1)
    );
    Ok(())
}
#[test]
fn strict_mrz_and_explicit_keyboard_normalization() -> TestResult {
    let key = BacKey::new("AB12", "740812", "120415")?;
    assert_eq!(key.expose_secret_document_number(), "AB12<<<<<");
    let input = "D23145890734";
    assert_eq!(
        BacKey::new(input, "340712", "950712")?.expose_secret_document_number(),
        input
    );
    assert_eq!(
        BacKey::from_keyboard_input(" <<AB 12< ", "740812", "120415")?
            .expose_secret_document_number(),
        "AB<12<<<<"
    );
    assert!(matches!(
        BacKey::new(" AB12", "740812", "120415"),
        Err(BacKeyError::InvalidDocumentNumber(
            ErrorReason::InvalidInput
        ))
    ));
    assert_eq!(
        BacKey::new("<AB", "<<<<<<", "12<<15")?.expose_secret_document_number(),
        "<AB<<<<<<"
    );
    Ok(())
}
#[test]
fn reject_invalid_characters_lengths_and_oversized_fields() {
    for number in ["", "aB12", "AB_12", "AB\n12", "AB\x0012", "é", "<<<<<<<<<"] {
        assert!(matches!(
            BacKey::new(number, "740812", "120415"),
            Err(BacKeyError::InvalidDocumentNumber(_))
        ));
    }
    let oversized = "A".repeat(MAX_BAC_DOCUMENT_NUMBER_BYTES + 1);
    for result in [
        BacKey::new(&oversized, "740812", "120415"),
        BacKey::from_keyboard_input(&oversized, "740812", "120415"),
    ] {
        assert!(matches!(
            result,
            Err(BacKeyError::InvalidDocumentNumber(
                ErrorReason::InvalidLength
            ))
        ));
    }
    for date in ["", "74081", "7408120", "74AB12", "74 812", "é1234"] {
        assert!(matches!(
            BacKey::new("AB12", date, "120415"),
            Err(BacKeyError::InvalidDateOfBirth(_))
        ));
        assert!(matches!(
            BacKey::new("AB12", "740812", date),
            Err(BacKeyError::InvalidDateOfExpiry(_))
        ));
    }
    assert!(matches!(
        BacStaticKeys::from_seed(&[0; 15]),
        Err(rmrtd_core::bac::BacErrorReason::Length)
    ));
    assert!(matches!(
        BacStaticKeys::from_seed(&[0; 17]),
        Err(rmrtd_core::bac::BacErrorReason::Length)
    ));
}
#[test]
fn access_key_privacy_and_independent_erasing_clones() -> TestResult {
    fn erased<T: zeroize::ZeroizeOnDrop>() {}
    erased::<BacKey>();
    erased::<BacStaticKeys>();
    let original = key()?;
    let mut copy = original.clone();
    assert_eq!(original, copy);
    assert_eq!(format!("{original:?}"), "BacKey([REDACTED])");
    zeroize::Zeroize::zeroize(&mut copy);
    assert_ne!(original, copy);
    assert_eq!(original.expose_secret_document_number(), "L898902C<");
    assert_eq!(format!("{:?}", keys()?), "BacStaticKeys([REDACTED])");
    Ok(())
}
