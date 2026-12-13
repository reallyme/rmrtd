// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::DocumentSignerTrust;
use openssl::asn1::{Asn1Integer, Asn1Time};
use openssl::bn::BigNum;
use openssl::ec::{Asn1Flag, EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, KeyUsage, SubjectKeyIdentifier,
};
use openssl::x509::{X509, X509NameBuilder};
use rmrtd_types::passport::CmsErrorReason;

#[derive(Debug)]
enum TestError {
    CertificateFixture,
    PathVerification,
}

impl From<CmsErrorReason> for TestError {
    fn from(_: CmsErrorReason) -> Self {
        Self::PathVerification
    }
}

impl From<openssl::error::ErrorStack> for TestError {
    fn from(_: openssl::error::ErrorStack) -> Self {
        Self::CertificateFixture
    }
}

const AT: i64 = 1_783_036_800;

#[test]
fn explicit_ec_paths_retain_signature_validity_and_strict_extension_checks() -> Result<(), TestError>
{
    let root_key = explicit_key(Nid::BRAINPOOL_P256R1)?;
    let leaf_key = explicit_key(Nid::X9_62_PRIME256V1)?;
    let root = certificate(&root_key, None, true, false)?;
    let leaf = certificate(&leaf_key, Some((&root, &root_key)), false, false)?;
    let with_critical_extension = certificate(&leaf_key, Some((&root, &root_key)), false, true)?;
    let unsupported_key = explicit_key(Nid::SECP256K1)?;
    let unsupported = certificate(&unsupported_key, Some((&root, &root_key)), false, false)?;
    let root_der = root.to_der()?;
    let leaf_der = leaf.to_der()?;
    let anchors = [root_der.as_slice()];
    let trust = DocumentSignerTrust::new(&anchors)?;
    let verified = trust.validate(&leaf_der, &[], AT)?;
    assert_eq!(verified.issuer(), root_der);
    for der in [with_critical_extension.to_der()?, unsupported.to_der()?] {
        assert_eq!(
            trust.validate(&der, &[], AT).err(),
            Some(CmsErrorReason::Trust)
        );
    }
    let mut wrong_signature = leaf_der.clone();
    if let Some(last) = wrong_signature.last_mut() {
        *last ^= 1;
    }
    assert_eq!(
        trust.validate(&wrong_signature, &[], AT).err(),
        Some(CmsErrorReason::Trust)
    );
    assert_eq!(
        trust.validate(&leaf_der, &[], AT + 86_400).err(),
        Some(CmsErrorReason::Time)
    );
    Ok(())
}

fn explicit_key(curve: Nid) -> Result<PKey<Private>, openssl::error::ErrorStack> {
    let mut group = EcGroup::from_curve_name(curve)?;
    group.set_asn1_flag(Asn1Flag::EXPLICIT_CURVE);
    PKey::from_ec_key(EcKey::generate(&group)?)
}

fn certificate(
    key: &PKey<Private>,
    issuer: Option<(&X509, &PKey<Private>)>,
    ca: bool,
    additional_critical_extension: bool,
) -> Result<X509, TestError> {
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_nid(
        Nid::COMMONNAME,
        if ca {
            "Synthetic root"
        } else {
            "Synthetic signer"
        },
    )?;
    let name = name.build();
    let mut builder = X509::builder()?;
    builder.set_version(2)?;
    let number = BigNum::from_u32(if ca { 1 } else { 128 })?;
    let serial = Asn1Integer::from_bn(&number)?;
    builder.set_serial_number(&serial)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(issuer.map_or(&name, |(issuer, _)| issuer.subject_name()))?;
    builder.set_pubkey(key)?;
    let not_before = Asn1Time::from_unix(AT - 3600)?;
    let not_after = Asn1Time::from_unix(AT + 3600)?;
    builder.set_not_before(&not_before)?;
    builder.set_not_after(&not_after)?;

    let mut constraints = BasicConstraints::new();
    let mut key_usage = KeyUsage::new();
    if ca {
        constraints.critical().ca();
        key_usage.key_cert_sign().crl_sign();
    } else {
        key_usage.digital_signature();
    }
    builder.append_extension(constraints.build()?)?;
    builder.append_extension(key_usage.critical().build()?)?;
    let ski = SubjectKeyIdentifier::new().build(&builder.x509v3_context(None, None))?;
    builder.append_extension(ski)?;
    if let Some((issuer, _)) = issuer {
        let aki = AuthorityKeyIdentifier::new()
            .keyid(true)
            .build(&builder.x509v3_context(Some(issuer), None))?;
        builder.append_extension(aki)?;
    }
    if additional_critical_extension {
        let oid = openssl::asn1::Asn1Object::from_str("1.3.6.1.4.1.32473.1")?;
        let contents = openssl::asn1::Asn1OctetString::new_from_bytes(b"\x05\0")?;
        builder.append_extension(openssl::x509::X509Extension::new_from_der(
            &oid, true, &contents,
        )?)?;
    }
    builder.sign(
        issuer.map_or(key, |(_, issuer_key)| issuer_key),
        MessageDigest::sha256(),
    )?;
    Ok(builder.build())
}
