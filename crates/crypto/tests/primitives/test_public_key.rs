// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_crypto::primitives::{PrimitiveErrorReason as Reason, PublicKeyInfoView};
// Test frames are bounded by the explicit 8,192-bit fixture below.
#[allow(clippy::unwrap_used)]
fn frame(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if body.len() < 128 {
        out.push(u8::try_from(body.len()).unwrap());
    } else if body.len() < 256 {
        out.extend([129, u8::try_from(body.len()).unwrap()]);
    } else {
        out.push(130);
        out.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}
fn key(algorithm: &[u8], bits: &[u8]) -> Vec<u8> {
    let mut body = frame(48, algorithm);
    let mut bit_string = vec![0];
    bit_string.extend_from_slice(bits);
    body.extend(frame(3, &bit_string));
    frame(48, &body)
}
#[test]
fn spki_requires_exact_der_and_canonical_named_domain_identifiers() {
    let algorithm = [
        6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 8, 42, 134, 72, 206, 61, 3, 1, 7,
    ];
    let valid = key(&algorithm, &[4, 1, 2]);
    assert!(PublicKeyInfoView::parse(&valid).is_ok());
    for params in [&[6, 0][..], &[6, 1, 128], &[6, 2, 128, 1], &[6, 1, 129]] {
        let mut raw = algorithm[..9].to_vec();
        raw.extend_from_slice(params);
        assert_eq!(
            PublicKeyInfoView::parse(&key(&raw, &[4, 1, 2])).err(),
            Some(Reason::Der)
        );
    }
    let mut trailing = valid.clone();
    trailing.push(0);
    assert_eq!(PublicKeyInfoView::parse(&trailing).err(), Some(Reason::Der));
    assert_eq!(
        PublicKeyInfoView::parse(&[0; 4097]).err(),
        Some(Reason::Size)
    );
}
#[test]
fn rsa_boundary_allows_an_8192_bit_modulus_der_sign_octet() -> Result<(), Reason> {
    let algorithm = [6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 1, 5, 0];
    let mut modulus = vec![255; 1025];
    modulus[0] = 0;
    let mut components = frame(2, &modulus);
    components.extend(frame(2, &[1, 0, 1]));
    let raw = key(&algorithm, &frame(48, &components));
    let view = PublicKeyInfoView::parse(&raw)?;
    assert_eq!(view.rsa_components()?.0.bit_length()?, 8192);
    modulus[1] = 127;
    let mut components = frame(2, &modulus);
    components.extend(frame(2, &[3]));
    assert_eq!(
        PublicKeyInfoView::parse(&key(&algorithm, &frame(48, &components))).err(),
        Some(Reason::Integer)
    );
    Ok(())
}

#[test]
fn explicit_domain_coefficients_and_seed_obey_field_width_and_bit_rules() -> Result<(), Reason> {
    for (a, seed, valid) in [
        (&[1][..], &[0, 128][..], true),
        (&[][..], &[0, 128][..], false),
        (&[1][..], &[3, 7][..], false),
        (&[1][..], &[1][..], false),
    ] {
        let mut field = vec![6, 7, 42, 134, 72, 206, 61, 1, 1];
        field.extend(frame(2, &[17]));
        let mut curve = frame(4, a);
        curve.extend(frame(4, &[1]));
        curve.extend(frame(3, seed));
        let mut params = vec![2, 1, 1];
        params.extend(frame(48, &field));
        params.extend(frame(48, &curve));
        params.extend(frame(4, &[4, 1, 1]));
        params.extend([2, 1, 19, 2, 1, 1]);
        let mut algorithm = vec![6, 7, 42, 134, 72, 206, 61, 2, 1];
        algorithm.extend(frame(48, &params));
        let raw = key(&algorithm, &[4, 1, 1]);
        if valid {
            assert!(
                PublicKeyInfoView::parse(&raw)?
                    .explicit_ec_parameters()?
                    .is_some()
            );
        } else {
            assert_eq!(PublicKeyInfoView::parse(&raw).err(), Some(Reason::Domain));
        }
    }
    Ok(())
}

#[test]
fn dh_parameters_and_public_integer_require_exact_positive_der() -> Result<(), Reason> {
    let mut algorithm = vec![6, 9, 42, 134, 72, 134, 247, 13, 1, 3, 1];
    algorithm.extend(frame(48, &[2, 1, 23, 2, 1, 2]));
    let raw = key(&algorithm, &[2, 1, 8]);
    let view = PublicKeyInfoView::parse(&raw)?;
    assert_eq!(view.dh_parameters()?.p, &[23]);
    for value in [&[2, 1, 8, 0][..], &[2, 2, 0, 8], &[2, 1, 255], &[2, 1, 0]] {
        assert!(PublicKeyInfoView::parse(&key(&algorithm, value)).is_err());
    }
    let mut algorithm = vec![6, 9, 42, 134, 72, 134, 247, 13, 1, 3, 1];
    algorithm.extend(frame(48, &[2, 1, 23, 2, 1, 2, 2, 1, 1, 2, 1, 1]));
    assert_eq!(
        PublicKeyInfoView::parse(&key(&algorithm, &[2, 1, 8])).err(),
        Some(Reason::Der)
    );
    Ok(())
}
#[cfg(feature = "host-crypto")]
#[test]
fn standard_dh_domain_rejects_an_inconsistent_explicit_subgroup_factor() -> Result<(), Reason> {
    use rmrtd_crypto::primitives::{
        DomainParameters, GroupId, GroupProvider, HostGroupProvider, ValidatedPublicKeyInfo,
    };
    fn integer(raw: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        if raw.first().is_some_and(|b| b & 128 != 0) {
            body.push(0);
        }
        body.extend_from_slice(raw);
        frame(2, &body)
    }
    let DomainParameters::Dh { p, g, q } = HostGroupProvider.parameters(GroupId::Dh1024Q160)?
    else {
        return Err(Reason::Domain);
    };
    let mut params = integer(&p);
    params.extend(integer(&g));
    params.extend(integer(&q));
    let mut algorithm = vec![6, 7, 42, 134, 72, 206, 62, 2, 1];
    algorithm.extend(frame(48, &params));
    assert!(ValidatedPublicKeyInfo::parse(&key(&algorithm, &integer(&g))).is_ok());
    params.extend(integer(&[1]));
    let mut algorithm = vec![6, 7, 42, 134, 72, 206, 62, 2, 1];
    algorithm.extend(frame(48, &params));
    assert_eq!(
        ValidatedPublicKeyInfo::parse(&key(&algorithm, &integer(&g))).err(),
        Some(Reason::Domain)
    );
    Ok(())
}

#[test]
fn restricted_rsa_pss_keys_cannot_encode_default_fields_or_repeated_restrictions()
-> Result<(), Reason> {
    let oid = [6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 10];
    let bits = [48, 6, 2, 1, 15, 2, 1, 3];
    let mut algorithm = oid.to_vec();
    algorithm.extend([48, 0]);
    assert!(PublicKeyInfoView::parse(&key(&algorithm, &bits)).is_ok());
    for params in [
        &[48, 5, 162, 3, 2, 1, 20][..],
        &[48, 5, 163, 3, 2, 1, 1],
        &[48, 10, 162, 3, 2, 1, 32, 162, 3, 2, 1, 32],
    ] {
        let mut algorithm = oid.to_vec();
        algorithm.extend_from_slice(params);
        assert_eq!(
            PublicKeyInfoView::parse(&key(&algorithm, &bits)).err(),
            Some(Reason::Der)
        );
    }
    let mut algorithm = oid.to_vec();
    algorithm.extend([48, 5, 162, 3, 2, 1, 32]);
    assert!(PublicKeyInfoView::parse(&key(&algorithm, &bits)).is_ok());
    #[cfg(feature = "host-crypto")]
    {
        let public = openssl::pkey::PKey::public_key_from_pem(include_bytes!(
            "../../../../vectors/positive/aa_iso9796_rsa_public.pem"
        ))
        .map_err(|_| Reason::PublicKey)?;
        let public = public.public_key_to_der().map_err(|_| Reason::PublicKey)?;
        let view = PublicKeyInfoView::parse(&public)?;
        assert!(
            rmrtd_crypto::primitives::ValidatedPublicKeyInfo::parse(&key(
                &algorithm,
                view.key_bits()
            ))
            .is_ok()
        );
        let mut noncanonical = oid.to_vec();
        noncanonical.extend([48, 5, 162, 3, 2, 1, 20]);
        assert_eq!(
            rmrtd_crypto::primitives::ValidatedPublicKeyInfo::parse(&key(
                &noncanonical,
                view.key_bits()
            ))
            .err(),
            Some(Reason::Der)
        );
    }
    Ok(())
}
