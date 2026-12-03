// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Opt-in native adapter for registered domains and public arithmetic.
use super::{
    DomainParameters, GroupId, GroupProvider, PrimitiveErrorReason as Reason,
    UncompressedPointView, UnsignedIntegerView,
};
use openssl::bn::{BigNum, BigNumContext, BigNumRef};
use openssl::dh::Dh;
use openssl::ec::{EcGroup, EcPoint, EcPointRef, PointConversionForm};
use openssl::nid::Nid;
use openssl::pkey::Params;
use rmrtd_types::SensitiveBytes;
pub struct HostGroupProvider;
fn fail<T>(_: T) -> Reason {
    Reason::Provider
}
fn bn() -> Result<BigNum, Reason> {
    BigNum::new().map_err(fail)
}
fn number(raw: &[u8]) -> Result<BigNum, Reason> {
    UnsignedIntegerView::from_octets(raw)?;
    BigNum::from_slice(raw).map_err(fail)
}
fn owned(raw: &BigNumRef) -> SensitiveBytes {
    SensitiveBytes::from_vec(raw.to_vec())
}
fn ctx() -> Result<BigNumContext, Reason> {
    BigNumContext::new().map_err(fail)
}
pub(super) fn ec(group: GroupId) -> Result<EcGroup, Reason> {
    let nid = match group {
        GroupId::NistP192 => Nid::X9_62_PRIME192V1,
        GroupId::BrainpoolP192 => Nid::BRAINPOOL_P192R1,
        GroupId::NistP224 => Nid::SECP224R1,
        GroupId::BrainpoolP224 => Nid::BRAINPOOL_P224R1,
        GroupId::NistP256 => Nid::X9_62_PRIME256V1,
        GroupId::BrainpoolP256 => Nid::BRAINPOOL_P256R1,
        GroupId::BrainpoolP320 => Nid::BRAINPOOL_P320R1,
        GroupId::NistP384 => Nid::SECP384R1,
        GroupId::BrainpoolP384 => Nid::BRAINPOOL_P384R1,
        GroupId::BrainpoolP512 => Nid::BRAINPOOL_P512R1,
        GroupId::NistP521 => Nid::SECP521R1,
        _ => return Err(Reason::Domain),
    };
    EcGroup::from_curve_name(nid).map_err(fail)
}
fn dh(group: GroupId) -> Result<Dh<Params>, Reason> {
    match group {
        GroupId::Dh1024Q160 => Dh::get_1024_160(),
        GroupId::Dh2048Q224 => Dh::get_2048_224(),
        GroupId::Dh2048Q256 => Dh::get_2048_256(),
        _ => return Err(Reason::Domain),
    }
    .map_err(fail)
}
fn encode(
    group: &EcGroup,
    point: &EcPointRef,
    ctx: &mut BigNumContext,
) -> Result<SensitiveBytes, Reason> {
    if point.is_infinity(group) {
        return Err(Reason::Point);
    }
    point
        .to_bytes(group, PointConversionForm::UNCOMPRESSED, ctx)
        .map(SensitiveBytes::from_vec)
        .map_err(fail)
}
fn point(group: &EcGroup, raw: &[u8], context: &mut BigNumContext) -> Result<EcPoint, Reason> {
    let (mut p, mut a, mut b) = (bn()?, bn()?, bn()?);
    group
        .components_gfp(&mut p, &mut a, &mut b, context)
        .map_err(fail)?;
    UncompressedPointView::parse(raw, &owned(&p))?;
    let point = EcPoint::from_bytes(group, raw, context).map_err(|_| Reason::Point)?;
    if point.is_infinity(group) || !point.is_on_curve(group, context).map_err(fail)? {
        return Err(Reason::Point);
    }
    let mut order = bn()?;
    group.order(&mut order, context).map_err(fail)?;
    let mut product = EcPoint::new(group).map_err(fail)?;
    product.mul2(group, &point, &order, context).map_err(fail)?;
    if !product.is_infinity(group) {
        return Err(Reason::Point);
    }
    Ok(point)
}
impl GroupProvider for HostGroupProvider {
    fn parameters(&self, group: GroupId) -> Result<DomainParameters, Reason> {
        if group.is_dh() {
            let group = dh(group)?;
            return Ok(DomainParameters::Dh {
                p: owned(group.prime_p()),
                g: owned(group.generator()),
                q: owned(group.prime_q().ok_or(Reason::Domain)?),
            });
        }
        let group = ec(group)?;
        let mut context = ctx()?;
        let (mut p, mut a, mut b, mut n, mut h) = (bn()?, bn()?, bn()?, bn()?, bn()?);
        group
            .components_gfp(&mut p, &mut a, &mut b, &mut context)
            .map_err(fail)?;
        group.order(&mut n, &mut context).map_err(fail)?;
        group.cofactor(&mut h, &mut context).map_err(fail)?;
        Ok(DomainParameters::Ec {
            p: owned(&p),
            a: owned(&a),
            b: owned(&b),
            generator: encode(
                &group,
                group.generator_opt().ok_or(Reason::Domain)?,
                &mut context,
            )?,
            order: owned(&n),
            cofactor: owned(&h),
        })
    }
    fn validate_public_key(&self, group: GroupId, raw: &[u8]) -> Result<(), Reason> {
        let mut context = ctx()?;
        // SEC 1 v2 3.2.2 validates finite coordinates, curve membership and
        // subgroup order; RFC 2631 2.1.5 applies the corresponding DH checks.
        if group.is_dh() {
            let group = dh(group)?;
            let y = number(raw)?;
            let mut upper = group.prime_p().to_owned().map_err(fail)?;
            upper.sub_word(1).map_err(fail)?;
            let one = BigNum::from_u32(1).map_err(fail)?;
            if y <= one || y >= upper {
                return Err(Reason::PublicKey);
            }
            let mut result = bn()?;
            result
                .mod_exp(
                    &y,
                    group.prime_q().ok_or(Reason::Domain)?,
                    group.prime_p(),
                    &mut context,
                )
                .map_err(fail)?;
            if result != one {
                return Err(Reason::PublicKey);
            }
            return Ok(());
        }
        point(&ec(group)?, raw, &mut context)?;
        Ok(())
    }
    fn reduce_public_field(&self, group: GroupId, raw: &[u8]) -> Result<SensitiveBytes, Reason> {
        let value = number(raw)?;
        let parameters = self.parameters(group)?;
        let p = number(parameters.prime())?;
        let mut reduced = bn()?;
        let mut context = ctx()?;
        reduced.nnmod(&value, &p, &mut context).map_err(fail)?;
        super::align_unsigned(&owned(&reduced), parameters.prime().len())
    }
    fn ec_add(&self, group: GroupId, lhs: &[u8], rhs: &[u8]) -> Result<SensitiveBytes, Reason> {
        let group = ec(group)?;
        let mut context = ctx()?;
        let lhs = point(&group, lhs, &mut context)?;
        let rhs = point(&group, rhs, &mut context)?;
        let mut sum = EcPoint::new(&group).map_err(fail)?;
        sum.add(&group, &lhs, &rhs, &mut context).map_err(fail)?;
        encode(&group, &sum, &mut context)
    }
    fn ec_multiply_public(
        &self,
        group: GroupId,
        raw: &[u8],
        scalar: &[u8],
    ) -> Result<SensitiveBytes, Reason> {
        let group = ec(group)?;
        let mut context = ctx()?;
        let point = point(&group, raw, &mut context)?;
        let scalar = number(scalar)?;
        let mut order = bn()?;
        group.order(&mut order, &mut context).map_err(fail)?;
        if scalar.num_bits() == 0 || scalar >= order {
            return Err(Reason::Scalar);
        }
        let mut product = EcPoint::new(&group).map_err(fail)?;
        product
            .mul2(&group, &point, &scalar, &mut context)
            .map_err(fail)?;
        encode(&group, &product, &mut context)
    }
    fn ec_decompress(&self, id: GroupId, x: &[u8], odd: bool) -> Result<SensitiveBytes, Reason> {
        let parameters = self.parameters(id)?;
        let x = super::align_unsigned(x, parameters.prime().len())?;
        if x.as_slice() >= parameters.prime() {
            return Err(Reason::Point);
        }
        let mut encoded = super::octets::buffer(x.len().checked_add(1).ok_or(Reason::Arithmetic)?)?;
        encoded.push(if odd { 3 } else { 2 });
        encoded.extend_from_slice(&x);
        let group = ec(id)?;
        let mut context = ctx()?;
        let decoded =
            EcPoint::from_bytes(&group, &encoded, &mut context).map_err(|_| Reason::Point)?;
        let raw = encode(&group, &decoded, &mut context)?;
        point(&group, &raw, &mut context)?;
        Ok(raw)
    }
}
