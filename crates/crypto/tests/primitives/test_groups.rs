// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_crypto::primitives::{
    DomainParameters, GroupId, GroupProvider, HostGroupProvider, PrimitiveErrorReason as Reason,
};
fn fixture() -> Result<serde_json::Value, Reason> {
    serde_json::from_str(include_str!(
        "../../../../vectors/positive/security_standard_domains.json"
    ))
    .map_err(|_| Reason::Domain)
}
#[test]
fn all_registered_domains_and_keys_match_independent_public_vectors() -> Result<(), Reason> {
    let fixture = fixture()?;
    let domains = fixture["domains"].as_array().ok_or(Reason::Domain)?;
    assert_eq!(domains.len(), 14);
    for value in domains {
        let id = u8::try_from(value["id"].as_u64().ok_or(Reason::Domain)?)
            .map_err(|_| Reason::Domain)?;
        let group = GroupId::try_from(id)?;
        let params = HostGroupProvider.parameters(group)?;
        let raw = hex::decode(value["public_key_hex"].as_str().ok_or(Reason::Domain)?)
            .map_err(|_| Reason::Domain)?;
        let raw = if group.is_dh() {
            rmrtd_core_integer_contents(&raw)?
        } else {
            raw.as_slice()
        };
        HostGroupProvider.validate_public_key(group, raw)?;
        if let DomainParameters::Ec { generator, .. } = &params {
            HostGroupProvider.validate_public_key(group, generator)?;
        }
        assert!(params.prime().len() >= 24);
        assert!(!params.order().is_empty());
    }
    Ok(())
}
fn rmrtd_core_integer_contents(raw: &[u8]) -> Result<&[u8], Reason> {
    if raw.first() != Some(&2) {
        return Err(Reason::Der);
    }
    let first = *raw.get(1).ok_or(Reason::Der)?;
    let offset = if first < 128 {
        2
    } else {
        2_usize
            .checked_add(usize::from(first & 127))
            .ok_or(Reason::Arithmetic)?
    };
    raw.get(offset..).ok_or(Reason::Der)
}
#[test]
fn public_ec_arithmetic_and_decompression_are_domain_bound() -> Result<(), Reason> {
    for group in GroupId::ALL.into_iter().filter(|group| !group.is_dh()) {
        let DomainParameters::Ec {
            p,
            generator,
            order,
            ..
        } = HostGroupProvider.parameters(group)?
        else {
            return Err(Reason::Domain);
        };
        let doubled = HostGroupProvider.ec_add(group, &generator, &generator)?;
        assert_eq!(
            HostGroupProvider.ec_multiply_public(group, &generator, &[2])?,
            doubled
        );
        assert_eq!(
            HostGroupProvider.ec_multiply_public(group, &generator, &[1])?,
            generator
        );
        assert_eq!(
            HostGroupProvider
                .ec_multiply_public(group, &generator, &[])
                .err(),
            Some(Reason::Scalar)
        );
        assert_eq!(
            HostGroupProvider
                .ec_multiply_public(group, &generator, &order)
                .err(),
            Some(Reason::Scalar)
        );
        let point = rmrtd_crypto::primitives::UncompressedPointView::parse(&generator, &p)?;
        let odd = point.y().last().is_some_and(|byte| byte & 1 == 1);
        assert_eq!(
            HostGroupProvider.ec_decompress(group, point.x(), odd)?,
            generator
        );
        assert_eq!(
            HostGroupProvider.ec_decompress(group, &p, false).err(),
            Some(Reason::Point)
        );
        assert_eq!(
            HostGroupProvider.reduce_public_field(group, &p)?.as_slice(),
            vec![0; p.len()]
        );
    }
    Ok(())
}
#[test]
fn invalid_domains_points_and_dh_public_values_fail() -> Result<(), Reason> {
    for id in [3, 4, 7, 19, 255] {
        assert_eq!(GroupId::try_from(id), Err(Reason::Domain));
    }
    for group in GroupId::ALL {
        for raw in [&[][..], &[0], &[1], &[4, 0, 0]] {
            assert!(HostGroupProvider.validate_public_key(group, raw).is_err());
        }
    }
    assert_eq!(
        HostGroupProvider
            .ec_add(GroupId::Dh1024Q160, &[], &[])
            .err(),
        Some(Reason::Domain)
    );
    Ok(())
}

#[test]
fn p256_doubling_has_a_literal_known_answer() -> Result<(), Reason> {
    let DomainParameters::Ec { generator, .. } = HostGroupProvider.parameters(GroupId::NistP256)?
    else {
        return Err(Reason::Domain);
    };
    let expected=hex::decode("047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc4766997807775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1").map_err(|_|Reason::Point)?;
    assert_eq!(
        HostGroupProvider
            .ec_multiply_public(GroupId::NistP256, &generator, &[2])?
            .as_slice(),
        expected
    );
    Ok(())
}
#[test]
fn public_key_parameter_binding_and_explicit_export_cover_every_group() -> Result<(), Reason> {
    use rmrtd_crypto::primitives::{EcDomainEncoding, PublicKeyInfoView, ValidatedPublicKeyInfo};
    let fixture = fixture()?;
    for row in fixture["domains"].as_array().ok_or(Reason::Domain)? {
        let id = GroupId::try_from(
            u8::try_from(row["id"].as_u64().ok_or(Reason::Domain)?).map_err(|_| Reason::Domain)?,
        )?;
        let algorithm = hex::decode(row["algorithm_hex"].as_str().ok_or(Reason::Domain)?)
            .map_err(|_| Reason::Der)?;
        let point = hex::decode(row["public_key_hex"].as_str().ok_or(Reason::Domain)?)
            .map_err(|_| Reason::Der)?;
        let mut bits = vec![0];
        bits.extend(point);
        let bits = rmrtd_crypto::encoding::encode_tlv(3, &bits).map_err(|_| Reason::Der)?;
        let raw = rmrtd_crypto::encoding::encode_tlv(48, &[algorithm, bits].concat())
            .map_err(|_| Reason::Der)?;
        let view = PublicKeyInfoView::parse(&raw)?;
        let validated = ValidatedPublicKeyInfo::parse(&raw)?;
        assert_eq!(validated.group(), Some(id));
        assert_eq!(validated.raw(), raw);
        if !id.is_dh() {
            assert!(view.explicit_ec_parameters()?.is_some());
            let explicit = validated.encode_ec(EcDomainEncoding::Explicit)?;
            assert_eq!(ValidatedPublicKeyInfo::parse(&explicit)?.group(), Some(id));
            let named = validated.encode_ec(EcDomainEncoding::Named)?;
            assert_eq!(ValidatedPublicKeyInfo::parse(&named)?.group(), Some(id));
        }
    }
    Ok(())
}
