// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_crypto::primitives::{
    DigestAlgorithm as D, PrimitiveErrorReason as R, PublicKeyInfoView, SignatureScheme as S,
    SignatureVerifier, SoftwareSignatureVerifier as V, VerificationPolicy as P,
};
use serde::Deserialize;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Corpus {
    schema_version: u8,
    data_class: String,
    message_hex: String,
    keys: Vec<Key>,
    cases: Vec<Case>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    group: u8,
    curve: String,
    bits: u32,
    named_hex: String,
    explicit_hex: String,
    no_cofactor_hex: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    group: u8,
    digest: String,
    signature_der: String,
    complement_der: String,
}
fn corpus() -> Result<Corpus, R> {
    let c: Corpus = serde_json::from_str(include_str!(
        "../../../../vectors/signature_provider/cases.json"
    ))
    .map_err(|_| R::Provider)?;
    assert_eq!(c.schema_version, 1);
    assert_eq!(c.data_class, "public_synthetic_signature_provider");
    assert_eq!((c.keys.len(), c.cases.len()), (7, 21));
    Ok(c)
}
fn bytes(v: &str) -> Result<Vec<u8>, R> {
    hex::decode(v).map_err(|_| R::Provider)
}
fn digest(v: &str) -> Result<D, R> {
    match v {
        "sha256" => Ok(D::Sha256),
        "sha384" => Ok(D::Sha384),
        "sha512" => Ok(D::Sha512),
        _ => Err(R::Provider),
    }
}
fn selected<'a>(c: &'a Corpus, row: &Case) -> Result<&'a Key, R> {
    c.keys
        .iter()
        .find(|k| k.group == row.group)
        .ok_or(R::Provider)
}
#[test]
fn independent_all_seven_curves_three_hashes_three_domains_and_both_s_values() -> Result<(), R> {
    let c = corpus()?;
    let message = bytes(&c.message_hex)?;
    let mut seen = std::collections::BTreeSet::new();
    let mut verified = 0;
    for row in &c.cases {
        let key = selected(&c, row)?;
        assert_eq!(row.id, format!("{}_{}", key.curve, row.digest));
        assert!(seen.insert((row.group, row.digest.as_str())));
        for encoded in [&key.named_hex, &key.explicit_hex, &key.no_cofactor_hex] {
            let raw = bytes(encoded)?;
            let key = PublicKeyInfoView::parse(&raw)?;
            for sig in [&row.signature_der, &row.complement_der] {
                V.verify(
                    &key,
                    S::Ecdsa(digest(&row.digest)?),
                    &message,
                    &bytes(sig)?,
                    P::default(),
                )?;
                verified += 1;
            }
        }
    }
    assert_eq!(verified, 126);
    Ok(())
}
#[test]
fn altered_messages_prehashes_and_signature_formats_fail_explicitly() -> Result<(), R> {
    let c = corpus()?;
    let mut message = bytes(&c.message_hex)?;
    message[0] ^= 1;
    for row in &c.cases {
        let raw = bytes(&selected(&c, row)?.named_hex)?;
        let key = PublicKeyInfoView::parse(&raw)?;
        let sig = bytes(&row.signature_der)?;
        let scheme = S::Ecdsa(digest(&row.digest)?);
        assert_eq!(
            V.verify(&key, scheme, &message, &sig, P::default()),
            Err(R::Verification)
        );
        let original = bytes(&c.message_hex)?;
        let prehash = rmrtd_crypto::primitives::digest_parts(digest(&row.digest)?, &[&original])?;
        assert_eq!(
            V.verify(&key, scheme, &prehash, &sig, P::default()),
            Err(R::Verification)
        );
        let mut suffix = sig.clone();
        suffix.push(0);
        assert_eq!(
            V.verify(&key, scheme, &original, &suffix, P::default()),
            Err(R::SignatureEncoding)
        );
        assert_eq!(
            V.verify(&key, scheme, &original, &[], P::default()),
            Err(R::Length)
        );
    }
    Ok(())
}
#[test]
fn every_selected_key_enforces_strength_and_point_validity() -> Result<(), R> {
    let c = corpus()?;
    let message = bytes(&c.message_hex)?;
    for key in &c.keys {
        let row = c
            .cases
            .iter()
            .find(|r| r.group == key.group)
            .ok_or(R::Provider)?;
        let sig = bytes(&row.signature_der)?;
        let raw = bytes(&key.named_hex)?;
        let parsed = PublicKeyInfoView::parse(&raw)?;
        let p = P {
            minimum_ec_bits: key.bits.checked_add(1).ok_or(R::Arithmetic)?,
            ..P::default()
        };
        assert_eq!(
            V.verify(&parsed, S::Ecdsa(D::Sha256), &message, &sig, p),
            Err(R::Policy)
        );
        let width = parsed.key_bits().len();
        let start = raw.len().checked_sub(width).ok_or(R::Arithmetic)?;
        let mut invalid = raw.clone();
        invalid.get_mut(start..).ok_or(R::Provider)?.fill(0);
        invalid[start] = 4;
        assert_eq!(
            V.verify(
                &PublicKeyInfoView::parse(&invalid)?,
                S::Ecdsa(D::Sha256),
                &message,
                &sig,
                P::default()
            ),
            Err(R::Point)
        );
        invalid[start] = 2;
        assert_eq!(
            V.verify(
                &PublicKeyInfoView::parse(&invalid)?,
                S::Ecdsa(D::Sha256),
                &message,
                &sig,
                P::default()
            ),
            Err(R::Point)
        );
    }
    Ok(())
}
// Fixture-only X.690 envelopes stay below the two-octet length bound.
fn frame(tag: u8, body: &[u8]) -> Result<Vec<u8>, R> {
    let mut out = vec![tag];
    if body.len() < 128 {
        out.push(u8::try_from(body.len()).map_err(|_| R::Size)?);
    } else if body.len() < 256 {
        out.extend([129, u8::try_from(body.len()).map_err(|_| R::Size)?]);
    } else {
        out.push(130);
        out.extend(
            u16::try_from(body.len())
                .map_err(|_| R::Size)?
                .to_be_bytes(),
        );
    }
    out.extend(body);
    Ok(out)
}
fn fields(raw: &[u8]) -> Result<Vec<&[u8]>, R> {
    use der_core::{Decode, EncodingRules, Header, Reader, SliceReader};
    let mut r =
        SliceReader::new_with_encoding_rules(raw, EncodingRules::Der).map_err(|_| R::Der)?;
    let h = Header::decode(&mut r).map_err(|_| R::Der)?;
    let body = r.read_slice(h.length()).map_err(|_| R::Der)?;
    let mut r =
        SliceReader::new_with_encoding_rules(body, EncodingRules::Der).map_err(|_| R::Der)?;
    let mut out = Vec::new();
    while !r.is_finished() {
        let start = usize::try_from(r.position()).map_err(|_| R::Arithmetic)?;
        let h = Header::decode(&mut r).map_err(|_| R::Der)?;
        r.read_slice(h.length()).map_err(|_| R::Der)?;
        let end = usize::try_from(r.position()).map_err(|_| R::Arithmetic)?;
        out.push(body.get(start..end).ok_or(R::Der)?);
    }
    Ok(out)
}
#[test]
fn complete_explicit_domain_binding_rejects_each_changed_mathematical_parameter() -> Result<(), R> {
    let c = corpus()?;
    let message = bytes(&c.message_hex)?;
    for key in &c.keys {
        let raw = bytes(&key.explicit_hex)?;
        let spki = fields(&raw)?;
        let algorithm = fields(spki[0])?;
        let params = fields(algorithm[1])?;
        let row = c
            .cases
            .iter()
            .find(|r| r.group == key.group)
            .ok_or(R::Provider)?;
        let sig = bytes(&row.signature_der)?;
        for (index, coefficient) in [
            (1, None),
            (2, Some(0)),
            (2, Some(1)),
            (3, None),
            (4, None),
            (5, None),
        ] {
            let mut changed = params[index].to_vec();
            if let Some(coefficient) = coefficient {
                let components = fields(params[index])?;
                let mut selected = components[coefficient].to_vec();
                *selected.last_mut().ok_or(R::Provider)? ^= 2;
                let body = components
                    .iter()
                    .enumerate()
                    .flat_map(|(i, p)| {
                        if i == coefficient {
                            selected.as_slice()
                        } else {
                            p
                        }
                    })
                    .copied()
                    .collect::<Vec<_>>();
                changed = frame(48, &body)?;
            } else {
                *changed.last_mut().ok_or(R::Provider)? ^= 2;
            }
            let p = params
                .iter()
                .enumerate()
                .flat_map(|(i, p)| if i == index { changed.as_slice() } else { p })
                .copied()
                .collect::<Vec<_>>();
            let mut alg = algorithm[0].to_vec();
            alg.extend(frame(48, &p)?);
            let mut body = frame(48, &alg)?;
            body.extend(spki[1]);
            let encoded = frame(48, &body)?;
            assert_eq!(
                V.verify(
                    &PublicKeyInfoView::parse(&encoded)?,
                    S::Ecdsa(D::Sha256),
                    &message,
                    &sig,
                    P::default()
                ),
                Err(R::Unsupported),
                "{}:{index}",
                key.curve
            );
        }
    }
    Ok(())
}
#[test]
fn unsupported_hashes_and_outer_size_policy_do_not_fall_through() -> Result<(), R> {
    let c = corpus()?;
    let key = bytes(&c.keys[0].named_hex)?;
    let key = PublicKeyInfoView::parse(&key)?;
    let message = bytes(&c.message_hex)?;
    let sig = bytes(&c.cases[0].signature_der)?;
    assert_eq!(
        V.verify(&key, S::Ecdsa(D::Sha1), &message, &sig, P::default()),
        Err(R::Policy)
    );
    for hash in [D::Sha1, D::Sha224] {
        assert_eq!(
            V.verify(
                &key,
                S::Ecdsa(hash),
                &message,
                &sig,
                P {
                    allow_sha1: true,
                    ..P::default()
                }
            ),
            Err(R::Unsupported)
        );
    }
    let large = vec![
        0;
        rmrtd_crypto::primitives::MAX_PRIMITIVE_BYTES
            .checked_add(1)
            .ok_or(R::Arithmetic)?
    ];
    assert_eq!(
        V.verify(&key, S::Ecdsa(D::Sha256), &large, &sig, P::default()),
        Err(R::Size)
    );
    Ok(())
}
