// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use proptest::prelude::{any, proptest};
use rmrtd_core::security::card_security::CardSecurity;
use rmrtd_core::sod::lds::LdsSecurityObject;
use rmrtd_core::sod::signed_data::{
    AuthenticatedContent, CmsTrustEvidence, SignatureVerifiedContent, SignedData, SignedDataView,
};
fn erasing<T: zeroize::ZeroizeOnDrop>() {}
#[test]
fn all_evidence_owners_require_drop_erasure() {
    erasing::<SignedData>();
    erasing::<SignatureVerifiedContent>();
    erasing::<AuthenticatedContent>();
    erasing::<CmsTrustEvidence>();
    erasing::<LdsSecurityObject>();
    erasing::<CardSecurity>();
}
proptest! {
 #[test]
 fn arbitrary_bounded_inputs_never_panic(raw in proptest::collection::vec(any::<u8>(),0..4096)) {
    let _=SignedDataView::parse(&raw);let _=SignedData::parse_sod(&raw);let _=LdsSecurityObject::parse(&raw);let _=CardSecurity::parse(&raw);
 }
}

#[test]
fn public_fixture_bytes_match_the_independent_sha256_manifest()
-> Result<(), rmrtd_core::errors::CmsErrorReason> {
    use rmrtd_core::errors::CmsErrorReason as Reason;
    use sha2::{Digest, Sha256};
    let manifest: std::collections::BTreeMap<String, String> =
        serde_json::from_str(include_str!("../../../../vectors/cms/sha256.json"))
            .map_err(|_| Reason::Structure)?;
    assert_eq!(manifest.len(), 35);
    for (name, expected) in manifest {
        assert!(
            name.ends_with(".der")
                && name.bytes().all(|byte| byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || byte == b'_'
                    || byte == b'.')
        );
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../vectors/cms")
            .join(name);
        let raw = std::fs::read(path).map_err(|_| Reason::Structure)?;
        assert_eq!(hex::encode(Sha256::digest(raw)), expected);
    }
    Ok(())
}
