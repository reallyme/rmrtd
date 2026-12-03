// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{decode, fixtures, info, integer, permissive_strength, set, tlv};
use rmrtd_core::security::infos::{
    Agreement, DomainEncoding, DomainParametersView, DomainValidator,
    SecurityInfoErrorReason as Reason, SecurityInfoLocation, SecurityInfoView, SecurityInfosView,
    StandardDomain, StandardDomainRegistry,
};
#[test]
fn all_fourteen_public_standard_domains_match_mathematical_parameters_and_valid_keys()
-> Result<(), Reason> {
    let registry = StandardDomainRegistry;
    for fixture in fixtures()? {
        let algorithm = decode(&fixture.algorithm_hex)?;
        let key = decode(&fixture.public_key_hex)?;
        let domain = DomainParametersView::parse(&algorithm, fixture.agreement.value())?;
        assert_eq!(domain.encoding(), DomainEncoding::Explicit);
        let id = registry.validate_domain(&domain)?;
        assert_eq!(id.id(), fixture.id);
        assert_eq!(id.bits(), fixture.bits);
        registry.validate_public_key(id, &key)?;
        let oid = if fixture.id <= 2 {
            [4, 0, 127, 0, 7, 2, 2, 1, 1]
        } else {
            [4, 0, 127, 0, 7, 2, 2, 1, 2]
        };
        let spki = tlv(
            0x30,
            &[algorithm, tlv(3, &[vec![0], key].concat())?].concat(),
        )?;
        let wire = info(&oid, &spki, Some(&integer(1)?))?;
        let view = SecurityInfoView::parse(&wire)?;
        view.check_algorithms_and_key(permissive_strength(), &registry)?;
    }
    Ok(())
}
#[test]
fn structurally_valid_unknown_domains_cannot_pass_use_policy() -> Result<(), Reason> {
    let dh = tlv(
        0x30,
        &[
            tlv(6, &[0x2a, 0x86, 0x48, 0xce, 0x3e, 2, 1])?,
            tlv(0x30, &[integer(23)?, integer(2)?, integer(11)?].concat())?,
        ]
        .concat(),
    )?;
    let domain = DomainParametersView::parse(&dh, Agreement::Dh)?;
    assert_eq!(
        StandardDomainRegistry.validate_domain(&domain),
        Err(Reason::UnknownDomain)
    );
    let named = tlv(
        0x30,
        &[
            tlv(6, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1])?,
            tlv(6, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7])?,
        ]
        .concat(),
    )?;
    let domain = DomainParametersView::parse(&named, Agreement::Ecdh)?;
    assert_eq!(domain.encoding(), DomainEncoding::Named);
    assert_eq!(
        StandardDomainRegistry.validate_domain(&domain),
        Err(Reason::DomainEncoding)
    );
    assert_eq!(
        DomainParametersView::parse(&named, Agreement::Dh).err(),
        Some(Reason::Agreement)
    );
    Ok(())
}
#[test]
fn invalid_points_and_dh_boundary_values_are_never_usable() -> Result<(), Reason> {
    let registry = StandardDomainRegistry;
    for id in [0, 1, 2] {
        let id = StandardDomain::from_id(id)?;
        for value in [0, 1] {
            assert_eq!(
                registry.validate_public_key(id, &integer(value)?),
                Err(Reason::Key)
            );
        }
    }
    for fixture in fixtures()?.into_iter().filter(|f| f.id >= 8) {
        let id = StandardDomain::from_id(u32::from(fixture.id))?;
        assert_eq!(registry.validate_public_key(id, &[0]), Err(Reason::Key));
        let mut key = decode(&fixture.public_key_hex)?;
        key.fill(0);
        key[0] = 4;
        assert_eq!(registry.validate_public_key(id, &key), Err(Reason::Key));
    }
    Ok(())
}
#[test]
fn explicit_domain_references_are_required_and_resolved_before_use() -> Result<(), Reason> {
    let fixture = fixtures()?
        .into_iter()
        .find(|f| f.id == 12)
        .ok_or(Reason::Structure)?;
    let explicit = info(
        &[4, 0, 127, 0, 7, 2, 2, 4, 2],
        &decode(&fixture.algorithm_hex)?,
        Some(&integer(32)?),
    )?;
    let pace = info(super::support::PACE, &integer(2)?, Some(&integer(32)?))?;
    let standard = info(super::support::PACE, &integer(2)?, Some(&integer(12)?))?;
    let wire = set(&[pace.clone(), standard.clone()])?;
    assert_eq!(
        SecurityInfosView::parse(&wire)?.validate_for_use(
            SecurityInfoLocation::CardAccess,
            permissive_strength(),
            &StandardDomainRegistry
        ),
        Err(Reason::MissingReference)
    );
    let wire = set(&[pace, explicit, standard])?;
    SecurityInfosView::parse(&wire)?.validate_for_use(
        SecurityInfoLocation::CardAccess,
        permissive_strength(),
        &StandardDomainRegistry,
    )?;
    Ok(())
}
#[test]
fn explicit_algorithm_boundaries_and_changed_parameters_are_rejected() -> Result<(), Reason> {
    for fixture in fixtures()? {
        let algorithm = decode(&fixture.algorithm_hex)?;
        let agreement = fixture.agreement.value();
        for cut in 0..algorithm.len() {
            assert_eq!(
                DomainParametersView::parse(&algorithm[..cut], agreement).err(),
                Some(Reason::Der)
            );
        }
        let parsed = DomainParametersView::parse(&algorithm, agreement)?;
        let prime = match &parsed {
            DomainParametersView::Dh(d) => d.p(),
            DomainParametersView::Ec(d) => d.p(),
            _ => return Err(Reason::Structure),
        };
        let offset = algorithm
            .windows(prime.len())
            .position(|value| value == prime)
            .ok_or(Reason::Structure)?;
        let last = offset
            .checked_add(prime.len())
            .and_then(|n| n.checked_sub(1))
            .ok_or(Reason::Arithmetic)?;
        let mut altered = algorithm.clone();
        altered[last] ^= 2;
        let domain = DomainParametersView::parse(&altered, agreement)?;
        assert_eq!(
            StandardDomainRegistry.validate_domain(&domain),
            Err(Reason::UnknownDomain)
        );
        altered = algorithm;
        altered.push(0);
        assert_eq!(
            DomainParametersView::parse(&altered, agreement).err(),
            Some(Reason::Der)
        );
    }
    Ok(())
}
#[test]
fn implicit_domains_and_zero_order_dh_are_not_valid_parameter_descriptions() -> Result<(), Reason> {
    let implicit = tlv(
        0x30,
        &[tlv(6, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1])?, tlv(5, &[])?].concat(),
    )?;
    assert_eq!(
        DomainParametersView::parse(&implicit, Agreement::Ecdh).err(),
        Some(Reason::DomainEncoding)
    );
    let invalid = tlv(
        0x30,
        &[
            tlv(6, &[0x2a, 0x86, 0x48, 0xce, 0x3e, 2, 1])?,
            tlv(0x30, &[integer(23)?, integer(2)?, integer(0)?].concat())?,
        ]
        .concat(),
    )?;
    assert_eq!(
        DomainParametersView::parse(&invalid, Agreement::Dh).err(),
        Some(Reason::Domain)
    );
    Ok(())
}
