// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Adapter to the existing host crypto provider. Parsing remains provider-free.
use super::{
    Agreement, DomainParametersView, DomainValidator, SecurityInfoErrorReason as Reason,
    StandardDomain,
};
use openssl::bn::{BigNum, BigNumContext};
use openssl::dh::Dh;
use openssl::ec::{EcGroup, EcPoint, PointConversionForm};
use openssl::nid::Nid;
use openssl::pkey::Params;
pub struct StandardDomainRegistry;
fn ec_group(id: StandardDomain) -> Result<EcGroup, Reason> {
    let nid = match id.id() {
        8 => Nid::X9_62_PRIME192V1,
        9 => Nid::BRAINPOOL_P192R1,
        10 => Nid::SECP224R1,
        11 => Nid::BRAINPOOL_P224R1,
        12 => Nid::X9_62_PRIME256V1,
        13 => Nid::BRAINPOOL_P256R1,
        14 => Nid::BRAINPOOL_P320R1,
        15 => Nid::SECP384R1,
        16 => Nid::BRAINPOOL_P384R1,
        17 => Nid::BRAINPOOL_P512R1,
        18 => Nid::SECP521R1,
        _ => return Err(Reason::Agreement),
    };
    EcGroup::from_curve_name(nid).map_err(|_| Reason::Domain)
}
fn dh_group(id: StandardDomain) -> Result<Dh<Params>, Reason> {
    match id.id() {
        0 => Dh::get_1024_160(),
        1 => Dh::get_2048_224(),
        2 => Dh::get_2048_256(),
        _ => return Err(Reason::Agreement),
    }
    .map_err(|_| Reason::Domain)
}
fn number(raw: &[u8]) -> Result<BigNum, Reason> {
    BigNum::from_slice(raw).map_err(|_| Reason::Domain)
}
fn bn() -> Result<BigNum, Reason> {
    BigNum::new().map_err(|_| Reason::Domain)
}
impl DomainValidator for StandardDomainRegistry {
    fn validate_domain(&self, domain: &DomainParametersView<'_>) -> Result<StandardDomain, Reason> {
        // ICAO 9303-11 9.5 and BSI TR-03110-3 A.2.1.3 prohibit use of
        // unverified explicit parameters. Exact mathematical registry matching
        // avoids attacker-selected primality work and establishes known groups.
        match domain {
            DomainParametersView::Standardized(id) => return Ok(*id),
            DomainParametersView::Named { .. } => return Err(Reason::DomainEncoding),
            DomainParametersView::Dh(d) => {
                let (p, g, q) = (number(d.p)?, number(d.g)?, d.q.map(number).transpose()?);
                for id in StandardDomain::ALL {
                    if id.agreement() == Agreement::Dh {
                        let group = dh_group(id)?;
                        if group.prime_p() == p.as_ref()
                            && group.generator() == g.as_ref()
                            && q.as_ref()
                                .is_none_or(|q| group.prime_q() == Some(q.as_ref()))
                        {
                            if let Some(j) = d.j {
                                let mut pm1 = number(d.p)?;
                                pm1.sub_word(1).map_err(|_| Reason::Domain)?;
                                let mut quotient = bn()?;
                                let mut remainder = bn()?;
                                let mut ctx = BigNumContext::new().map_err(|_| Reason::Domain)?;
                                quotient
                                    .div_rem(
                                        &mut remainder,
                                        &pm1,
                                        group.prime_q().ok_or(Reason::Domain)?,
                                        &mut ctx,
                                    )
                                    .map_err(|_| Reason::Domain)?;
                                if quotient != number(j)? || remainder.num_bits() != 0 {
                                    return Err(Reason::Domain);
                                }
                            }
                            return Ok(id);
                        }
                    }
                }
            }
            DomainParametersView::Ec(d) => {
                let (p, a, b, n, h) = (
                    number(d.p)?,
                    number(d.a)?,
                    number(d.b)?,
                    number(d.order)?,
                    number(d.cofactor.unwrap_or(&[1]))?,
                );
                let mut ctx = BigNumContext::new().map_err(|_| Reason::Domain)?;
                for id in StandardDomain::ALL {
                    if id.agreement() == Agreement::Ecdh {
                        let group = ec_group(id)?;
                        let (mut rp, mut ra, mut rb, mut rn, mut rh) =
                            (bn()?, bn()?, bn()?, bn()?, bn()?);
                        group
                            .components_gfp(&mut rp, &mut ra, &mut rb, &mut ctx)
                            .map_err(|_| Reason::Domain)?;
                        group.order(&mut rn, &mut ctx).map_err(|_| Reason::Domain)?;
                        group
                            .cofactor(&mut rh, &mut ctx)
                            .map_err(|_| Reason::Domain)?;
                        if rp == p
                            && ra == a
                            && rb == b
                            && rn == n
                            && rh == h
                            && group
                                .generator_opt()
                                .ok_or(Reason::Domain)?
                                .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)
                                .map_err(|_| Reason::Domain)?
                                == d.generator
                        {
                            return Ok(id);
                        }
                    }
                }
            }
        }
        Err(Reason::UnknownDomain)
    }
    fn validate_public_key(&self, domain: StandardDomain, encoded: &[u8]) -> Result<(), Reason> {
        let mut ctx = BigNumContext::new().map_err(|_| Reason::Key)?;
        match domain.agreement() {
            Agreement::Dh => {
                let group = dh_group(domain)?;
                let value =
                    crate::parsing::asn1::DerValue::parse(encoded).map_err(|_| Reason::Key)?;
                let y = number(super::fields::positive(value).map_err(|_| Reason::Key)?)?;
                let mut last = group.prime_p().to_owned().map_err(|_| Reason::Key)?;
                last.sub_word(1).map_err(|_| Reason::Key)?;
                let one = BigNum::from_u32(1).map_err(|_| Reason::Key)?;
                if y <= one || y >= last {
                    return Err(Reason::Key);
                }
                let q = group.prime_q().ok_or(Reason::Key)?;
                let mut residue = bn()?;
                residue
                    .mod_exp(&y, q, group.prime_p(), &mut ctx)
                    .map_err(|_| Reason::Key)?;
                if residue != one {
                    return Err(Reason::Key);
                }
            }
            Agreement::Ecdh => {
                let group = ec_group(domain)?;
                let point =
                    EcPoint::from_bytes(&group, encoded, &mut ctx).map_err(|_| Reason::Key)?;
                if point.is_infinity(&group)
                    || !point
                        .is_on_curve(&group, &mut ctx)
                        .map_err(|_| Reason::Key)?
                {
                    return Err(Reason::Key);
                }
                let mut order = bn()?;
                group.order(&mut order, &mut ctx).map_err(|_| Reason::Key)?;
                let mut check = EcPoint::new(&group).map_err(|_| Reason::Key)?;
                check
                    .mul2(&group, &point, &order, &mut ctx)
                    .map_err(|_| Reason::Key)?;
                if !check.is_infinity(&group) {
                    return Err(Reason::Key);
                }
            }
        }
        Ok(())
    }
}
