// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "../common/read_bsi_fixture.rs"]
mod bsi_fixture;
use super::support::{ATTRS, CARD, Node, RSA, SD, SI, mutate, rejected};
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::errors::CmsErrorReason as Reason;
use rmrtd_core::security::card_security::{CardSecurity, CardSecurityError};
use rmrtd_core::sod::signed_data::{
    CmsContentType, CmsDigest, CmsSignature, SignedData, SignedDataView, SignerIdentifierView,
};
#[test]
fn received_evidence_and_selected_signer_are_exact() -> Result<(), Reason> {
    let owner = SignedData::parse(RSA)?;
    let view = owner.view()?;
    assert_eq!(view.content_type(), CmsContentType::Sod);
    assert_eq!(view.digest(), CmsDigest::Sha256);
    assert_eq!(
        view.signature_algorithm(),
        CmsSignature::RsaPkcs1(CmsDigest::Sha256)
    );
    assert_eq!(
        view.signer_certificate(),
        include_bytes!("../../../../vectors/cms/rsa_dsc.der")
    );
    assert_eq!(view.certificates().len(), 2);
    assert!(matches!(
        view.signer_identifier(),
        SignerIdentifierView::IssuerAndSerial { .. }
    ));
    assert_eq!(owner.encode_lds()?.as_slice(), RSA);
    assert_eq!(SignedData::parse_sod(&owner.encode_sod()?)?.raw(), RSA);
    assert!(format!("{owner:?} {view:?}").contains("[REDACTED]"));
    let ski = SignedDataView::parse(include_bytes!("../../../../vectors/cms/sod_ski.der"))?;
    assert!(matches!(
        ski.signer_identifier(),
        SignerIdentifierView::SubjectKeyIdentifier(_)
    ));
    Ok(())
}
#[test]
fn signer_identifier_requires_one_exact_certificate_match() -> Result<(), Reason> {
    let missing = mutate(RSA, &[1, 0, 4, 0, 1, 1], |n| n.value = vec![127])?;
    rejected(&missing, Reason::MissingSigner);
    let missing = mutate(RSA, &[1, 0, 3], |n| {
        n.children.retain(|c| {
            c.encode().ok().as_deref()
                != Some(include_bytes!("../../../../vectors/cms/rsa_dsc.der"))
        })
    })?;
    rejected(&missing, Reason::MissingSigner);
    let ambiguous = mutate(RSA, &[1, 0, 3], |n| {
        n.children.extend(n.children.clone());
        n.children.sort_by_cached_key(|c| c.encode().ok());
    })?;
    rejected(&ambiguous, Reason::AmbiguousSigner);
    let missing = mutate(RSA, SD, |n| {
        n.children.remove(3);
    })?;
    rejected(&missing, Reason::Structure);
    let unordered = mutate(RSA, &[1, 0, 3], |n| n.children.reverse())?;
    rejected(&unordered, Reason::Der);
    Ok(())
}
#[test]
fn versions_and_cardinality_are_bound_to_the_profile() -> Result<(), Reason> {
    for (path, reason) in [
        (&[1, 0, 0][..], Reason::Version),
        (&[1, 0, 4, 0, 0][..], Reason::Version),
    ] {
        rejected(&mutate(RSA, path, |n| n.value = vec![9])?, reason);
    }
    rejected(
        &mutate(RSA, &[1, 0, 4], |n| n.children.extend(n.children.clone()))?,
        Reason::SignerCount,
    );
    rejected(
        &mutate(RSA, SI, |n| n.children.push(n.children[0].clone()))?,
        Reason::Attributes,
    );
    rejected(
        &mutate(RSA, SD, |n| n.children.push(n.children[0].clone()))?,
        Reason::Structure,
    );
    rejected(
        &mutate(RSA, &[1, 0, 1], |n| {
            n.children.clear();
            n.value.clear();
        })?,
        Reason::DigestAlgorithm,
    );
    rejected(
        &mutate(RSA, &[1, 0, 4, 0, 2, 0], |n| {
            n.value = vec![43, 14, 3, 2, 26]
        })?,
        Reason::DigestMismatch,
    );
    Ok(())
}
#[test]
fn signed_attributes_require_single_bound_content_type_and_digest() -> Result<(), Reason> {
    for index in 0..2 {
        rejected(
            &mutate(RSA, ATTRS, |n| {
                n.children.remove(index);
            })?,
            Reason::MissingAttribute,
        );
    }
    rejected(
        &mutate(RSA, ATTRS, |n| {
            n.children.insert(0, n.children[0].clone());
        })?,
        Reason::DuplicateAttribute,
    );
    rejected(
        &mutate(RSA, ATTRS, |n| n.children.reverse())?,
        Reason::AttributeOrder,
    );
    rejected(
        &mutate(RSA, &[1, 0, 4, 0, 3, 0, 1, 0], |n| n.value = vec![42, 3, 4])?,
        Reason::AttributeContentType,
    );
    rejected(
        &mutate(RSA, &[1, 0, 4, 0, 3, 1, 1, 0], |n| n.value = vec![0; 31])?,
        Reason::DigestLength,
    );
    rejected(
        &mutate(RSA, &[1, 0, 4, 0, 3, 1, 1], |n| {
            n.children.extend(n.children.clone())
        })?,
        Reason::Attributes,
    );
    Ok(())
}
#[test]
fn card_security_requires_signed_attributes_for_non_data_content() -> Result<(), Reason> {
    assert!(CardSecurity::parse(CARD).is_ok());

    // RFC 5652 section 5.3 requires signed attributes when eContentType is
    // not id-data. A direct content signature cannot replace that binding.
    // Derive the invalid object from the synthetic CMS fixture so its
    // certificate and encapsulated content stay identical to the valid case.
    let missing = mutate(CARD, SI, |signer| {
        signer.children.remove(3);
    })?;
    assert_eq!(
        SignedDataView::parse(&missing).err(),
        Some(Reason::Structure)
    );
    assert!(matches!(
        CardSecurity::parse(&missing),
        Err(CardSecurityError::Cms(Reason::Structure))
    ));
    Ok(())
}
#[test]
fn untrusted_optional_fields_are_retained_without_conferring_trust() -> Result<(), Reason> {
    let raw = mutate(RSA, SI, |n| {
        n.children.push(Node {
            tag: 0xA1,
            value: Vec::new(),
            children: vec![Node {
                tag: 0x30,
                value: vec![6, 2, 42, 3, 49, 3, 2, 1, 7],
                children: Vec::new(),
            }],
        })
    })?;
    let view = SignedDataView::parse(&raw)?;
    assert!(view.unsigned_attributes().is_some());
    let invalid = mutate(RSA, SI, |n| {
        let mut attrs = n.children[3].clone();
        attrs.tag = 0xA1;
        n.children.push(attrs);
    })?;
    rejected(&invalid, Reason::Attributes);
    let raw = mutate(RSA, SD, |n| {
        n.children.insert(
            4,
            Node {
                tag: 0xA1,
                value: vec![48, 0],
                children: Vec::new(),
            },
        )
    })?;
    assert_eq!(
        SignedDataView::parse(&raw)?.crls(),
        Some(&[0xA1, 2, 48, 0][..])
    );
    Ok(())
}
#[test]
fn every_truncation_and_oversized_input_is_rejected() {
    for end in 0..RSA.len() {
        assert!(SignedDataView::parse(&RSA[..end]).is_err());
    }
    let mut suffix = RSA.to_vec();
    suffix.extend([5, 0]);
    rejected(&suffix, Reason::Der);
    rejected(&vec![0; 65_537], Reason::Size);
    assert!(SignedData::parse_sod(CARD).is_err());
}
#[test]
#[ignore = "requires a locally supplied BSI specimen corpus"]
fn bsi2008_legacy_profile_requires_explicit_policy()
-> Result<(), rmrtd_core::PassportValidationError> {
    use rmrtd_core::sod::signed_data::{CmsPolicy, HostCmsCrypto};
    let raw = bsi_fixture::read("EF_SOD.bin")?;
    let raw = raw.as_slice();
    let owner = SignedData::parse_sod(raw)?;
    let view = owner.view()?;
    assert_eq!(
        view.verify_signature(&HostCmsCrypto, CmsPolicy::default())
            .err(),
        Some(Reason::AlgorithmPolicy)
    );
    assert_eq!(
        view.verify_signature(
            &HostCmsCrypto,
            CmsPolicy {
                allow_sha1: true,
                ..CmsPolicy::default()
            }
        )
        .err(),
        Some(Reason::AlgorithmPolicy)
    );
    view.verify_signature(&HostCmsCrypto, CmsPolicy::allow_older_sod_profiles())?;
    let components = rmrtd_core::parse_sod_cms_components(raw)?;
    assert_eq!(
        components.encapsulated_content,
        rmrtd_core::verify_sod_signed_attributes_and_extract_content(raw)?
    );
    Ok(())
}
