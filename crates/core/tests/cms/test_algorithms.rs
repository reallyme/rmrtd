// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{ATTRS, Node, RSA, SI, mutate};
use rmrtd_core::errors::CmsErrorReason as Reason;
use rmrtd_core::sod::signed_data::{
    CmsDigest, CmsPolicy, CmsSignature, HostCmsCrypto, SignedDataView,
};
fn algorithm(oid: &[u8], null: bool) -> Result<Vec<u8>, Reason> {
    let mut fields = vec![Node {
        tag: 6,
        value: oid.to_vec(),
        children: Vec::new(),
    }];
    if null {
        fields.push(Node {
            tag: 5,
            value: Vec::new(),
            children: Vec::new(),
        });
    }
    Node {
        tag: 48,
        value: Vec::new(),
        children: fields,
    }
    .encode()
}
#[test]
fn typed_signature_identifiers_bind_the_digest_and_parameters() -> Result<(), Reason> {
    for (suffix, digest) in [
        (5, CmsDigest::Sha1),
        (14, CmsDigest::Sha224),
        (11, CmsDigest::Sha256),
        (12, CmsDigest::Sha384),
        (13, CmsDigest::Sha512),
    ] {
        let mut oid = vec![42, 134, 72, 134, 247, 13, 1, 1];
        oid.push(suffix);
        for null in [false, true] {
            assert_eq!(
                CmsSignature::parse(&algorithm(&oid, null)?, digest)?,
                CmsSignature::RsaPkcs1(digest)
            );
        }
    }
    for (suffix, digest) in [
        (1, CmsDigest::Sha224),
        (2, CmsDigest::Sha256),
        (3, CmsDigest::Sha384),
        (4, CmsDigest::Sha512),
    ] {
        let mut oid = vec![42, 134, 72, 206, 61, 4, 3];
        oid.push(suffix);
        assert_eq!(
            CmsSignature::parse(&algorithm(&oid, false)?, digest)?,
            CmsSignature::Ecdsa(digest)
        );
        assert_eq!(
            CmsSignature::parse(&algorithm(&oid, true)?, digest),
            Err(Reason::Parameters)
        );
    }
    let generic = [42, 134, 72, 134, 247, 13, 1, 1, 1];
    assert_eq!(
        CmsSignature::parse(&algorithm(&generic, true)?, CmsDigest::Sha512)?,
        CmsSignature::RsaPkcs1(CmsDigest::Sha512)
    );
    for oid in [
        &[42, 134, 72, 134, 247, 13, 1, 1, 2][..],
        &[42, 134, 72, 134, 247, 13, 1, 1, 4],
        &[42, 134, 72, 206, 61, 2, 1],
        &[42, 3, 4],
    ] {
        assert_eq!(
            CmsSignature::parse(&algorithm(oid, false)?, CmsDigest::Sha256),
            Err(Reason::SignatureAlgorithm)
        );
    }
    Ok(())
}
fn protection_attributes(raw: &[u8]) -> Result<Vec<u8>, Reason> {
    let mut root = Node::parse(raw)?;
    let signer = root.at(SI)?;
    let digest = signer.children[2].clone();
    let mut signature = signer.children[4].clone();
    signature.tag = 0xA1;
    let attribute = Node {
        tag: 48,
        value: Vec::new(),
        children: vec![
            Node {
                tag: 6,
                value: vec![42, 134, 72, 134, 247, 13, 1, 9, 52],
                children: Vec::new(),
            },
            Node {
                tag: 49,
                value: Vec::new(),
                children: vec![Node {
                    tag: 48,
                    value: Vec::new(),
                    children: vec![digest, signature],
                }],
            },
        ],
    };
    signer.children[3].children.push(attribute);
    signer.children[3]
        .children
        .sort_by_cached_key(|n| n.encode().ok());
    root.encode()
}
#[test]
fn protected_algorithm_identifiers_are_validated_modulo_permitted_encodings() -> Result<(), Reason>
{
    let raw = protection_attributes(RSA)?;
    let view = SignedDataView::parse(&raw)?;
    assert_eq!(
        view.verify_signature(&HostCmsCrypto, CmsPolicy::default())
            .err(),
        Some(Reason::Signature)
    );
    let parsed = Node::parse(&raw)?;
    let mut locate = parsed.clone();
    let index = locate
        .at(ATTRS)?
        .children
        .iter()
        .position(|n| {
            n.children
                .first()
                .is_some_and(|v| v.value.last() == Some(&52))
        })
        .ok_or(Reason::Attributes)?;
    let path = [1, 0, 4, 0, 3, index, 1, 0, 0, 0];
    let mismatch = mutate(&raw, &path, |n| n.value = vec![43, 14, 3, 2, 26])?;
    assert_eq!(
        SignedDataView::parse(&mismatch).err(),
        Some(Reason::DigestMismatch)
    );
    let path = [1, 0, 4, 0, 3, index, 1, 0, 1, 0];
    let mismatch = mutate(&raw, &path, |n| {
        n.value = vec![42, 134, 72, 134, 247, 13, 1, 1, 12]
    })?;
    assert_eq!(
        SignedDataView::parse(&mismatch).err(),
        Some(Reason::DigestMismatch)
    );
    Ok(())
}

#[test]
fn provider_entry_points_enforce_budgets_and_precise_integrity_errors() -> Result<(), Reason> {
    use rmrtd_core::sod::signed_data::{
        CmsCryptoProvider, CmsTrustProvider, HostCmsTrust, RevocationUnavailable,
    };
    let view = SignedDataView::parse(RSA)?;
    let anchors = [super::support::ROOT];
    let trust = HostCmsTrust::new(&anchors, &RevocationUnavailable)?;
    let oversized = vec![0; 8193];
    assert_eq!(
        HostCmsCrypto.verify(
            &oversized,
            CmsSignature::RsaPkcs1(CmsDigest::Sha256),
            &[],
            &[],
            CmsPolicy::default()
        ),
        Err(Reason::Size)
    );
    assert_eq!(
        trust
            .validate_chain(view.signer_certificate(), &[&oversized], super::support::AT)
            .err(),
        Some(Reason::Size)
    );
    assert_eq!(
        HostCmsCrypto.verify(
            view.signer_certificate(),
            CmsSignature::RsaPkcs1(CmsDigest::Sha1),
            &[],
            &[],
            CmsPolicy::default()
        ),
        Err(Reason::AlgorithmPolicy)
    );
    assert_eq!(
        HostCmsCrypto.verify(
            view.signer_certificate(),
            CmsSignature::RsaPss(rmrtd_core::sod::signed_data::PssParameters {
                hash: CmsDigest::Sha256,
                mgf_hash: CmsDigest::Sha384,
                salt_length: 32
            }),
            &[],
            &[],
            CmsPolicy::default()
        ),
        Err(Reason::AlgorithmPolicy)
    );
    let mut trailing = view.signer_certificate().to_vec();
    trailing.extend([5, 0]);
    assert_eq!(
        trust
            .validate_chain(&trailing, &[], super::support::AT)
            .err(),
        Some(Reason::Certificate)
    );
    for reason in [
        Reason::Signature,
        Reason::MessageDigest,
        Reason::DataGroupDigest,
    ] {
        let error = rmrtd_core::PassportValidationError::SignedSecurityObject(reason);
        assert_eq!(error.stable_code(), "CMS_SECURITY_OBJECT_INVALID");
        assert!(error.is_terminal_security_violation());
    }
    assert!(
        !rmrtd_core::PassportValidationError::SignedSecurityObject(Reason::Trust)
            .is_terminal_security_violation()
    );
    Ok(())
}
