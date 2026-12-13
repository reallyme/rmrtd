// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    DomainParameters, GroupId, GroupProvider, HostGroupProvider, PrimitiveErrorReason as Reason,
    PublicKeyAlgorithm, PublicKeyInfoView,
};
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{Asn1Flag, EcKey, PointConversionForm};
use openssl::pkey::{Id, PKey};
use rmrtd_types::SensitiveBytes;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcDomainEncoding {
    Explicit,
    Named,
}
pub struct ValidatedPublicKeyInfo {
    received: SensitiveBytes,
    algorithm: PublicKeyAlgorithm,
    group: Option<GroupId>,
    bits: u32,
}
impl ValidatedPublicKeyInfo {
    pub fn parse(raw: &[u8]) -> Result<Self, Reason> {
        let view = PublicKeyInfoView::parse(raw)?;
        if view.algorithm() == PublicKeyAlgorithm::Ec {
            view.explicit_ec_parameters()?;
        }
        let key = PKey::public_key_from_der(raw).map_err(|_| Reason::PublicKey)?;
        let bits = key.bits();
        let group = match key.id() {
            Id::RSA | Id::RSA_PSS => {
                if !(1024..=8192).contains(&bits) {
                    return Err(Reason::PublicKey);
                }
                None
            }
            Id::EC => {
                if bits > 521 {
                    return Err(Reason::Domain);
                }
                let ec = key.ec_key().map_err(|_| Reason::PublicKey)?;
                let mut context = BigNumContext::new().map_err(|_| Reason::Provider)?;
                let group = ec.group();
                let (mut p, mut a, mut b, mut n, mut h) = (bn()?, bn()?, bn()?, bn()?, bn()?);
                group
                    .components_gfp(&mut p, &mut a, &mut b, &mut context)
                    .map_err(|_| Reason::Domain)?;
                group
                    .order(&mut n, &mut context)
                    .map_err(|_| Reason::Domain)?;
                group
                    .cofactor(&mut h, &mut context)
                    .map_err(|_| Reason::Domain)?;
                let generator = group
                    .generator_opt()
                    .ok_or(Reason::Domain)?
                    .to_bytes(group, PointConversionForm::UNCOMPRESSED, &mut context)
                    .map(SensitiveBytes::from_vec)
                    .map_err(|_| Reason::Domain)?;
                let mut selected = None;
                for id in GroupId::ALL.into_iter().filter(|id| !id.is_dh()) {
                    if let DomainParameters::Ec {
                        p: rp,
                        a: ra,
                        b: rb,
                        generator: rg,
                        order: rn,
                        cofactor: rh,
                    } = HostGroupProvider.parameters(id)?
                        && num(&rp)? == p
                        && num(&ra)? == a
                        && num(&rb)? == b
                        && num(&rn)? == n
                        && num(&rh)? == h
                        && rg == generator
                    {
                        selected = Some(id);
                        break;
                    }
                }
                let selected = selected.ok_or(Reason::Domain)?;
                let public = ec
                    .public_key()
                    .to_bytes(group, PointConversionForm::UNCOMPRESSED, &mut context)
                    .map(SensitiveBytes::from_vec)
                    .map_err(|_| Reason::PublicKey)?;
                HostGroupProvider.validate_public_key(selected, &public)?;
                Some(selected)
            }
            Id::DH | Id::DHX => {
                let dh = key.dh().map_err(|_| Reason::PublicKey)?;
                let received = view.dh_parameters()?;
                let mut selected = None;
                for id in GroupId::ALL.into_iter().filter(|id| id.is_dh()) {
                    if let DomainParameters::Dh { p, g, q } = HostGroupProvider.parameters(id)?
                        && num(&p)?.as_ref() == dh.prime_p()
                        && num(&g)?.as_ref() == dh.generator()
                        && dh.prime_q().is_none_or(|actual| {
                            num(&q).is_ok_and(|expected| expected.as_ref() == actual)
                        })
                    {
                        if let Some(actual_q) = received.q
                            && num(actual_q)? != num(&q)?
                        {
                            return Err(Reason::Domain);
                        }
                        if let Some(j) = received.j {
                            // RFC 2631 2.2.2 validates the subgroup factor j=(p-1)/q.
                            let mut numerator = num(&p)?;
                            numerator.sub_word(1).map_err(|_| Reason::Domain)?;
                            let mut quotient = bn()?;
                            let mut context = BigNumContext::new().map_err(|_| Reason::Provider)?;
                            let subgroup = num(&q)?;
                            quotient
                                .checked_div(&numerator, &subgroup, &mut context)
                                .map_err(|_| Reason::Domain)?;
                            if quotient != num(j)? {
                                return Err(Reason::Domain);
                            }
                        }
                        selected = Some(id);
                        break;
                    }
                }
                let selected = selected.ok_or(Reason::Domain)?;
                HostGroupProvider.validate_public_key(selected, &dh.public_key().to_vec())?;
                Some(selected)
            }
            _ => return Err(Reason::Unsupported),
        };
        Ok(Self {
            received: super::octets::copy(raw)?,
            algorithm: view.algorithm(),
            group,
            bits,
        })
    }
    pub fn raw(&self) -> &[u8] {
        &self.received
    }
    pub fn algorithm(&self) -> PublicKeyAlgorithm {
        self.algorithm
    }
    pub fn group(&self) -> Option<GroupId> {
        self.group
    }
    pub fn bits(&self) -> u32 {
        self.bits
    }
    pub fn encode_ec(&self, encoding: EcDomainEncoding) -> Result<SensitiveBytes, Reason> {
        if self.algorithm != PublicKeyAlgorithm::Ec {
            return Err(Reason::PublicKey);
        }
        let group = self.group.ok_or(Reason::Domain)?;
        let key = PKey::public_key_from_der(&self.received).map_err(|_| Reason::PublicKey)?;
        let ec = key.ec_key().map_err(|_| Reason::PublicKey)?;
        let mut context = BigNumContext::new().map_err(|_| Reason::Provider)?;
        let point = ec
            .public_key()
            .to_bytes(ec.group(), PointConversionForm::UNCOMPRESSED, &mut context)
            .map(SensitiveBytes::from_vec)
            .map_err(|_| Reason::PublicKey)?;
        encode_ec_public_key_info(group, &point, encoding)
    }
}
pub fn encode_ec_public_key_info(
    id: GroupId,
    point: &[u8],
    encoding: EcDomainEncoding,
) -> Result<SensitiveBytes, Reason> {
    HostGroupProvider.validate_public_key(id, point)?;
    let mut group = super::host_groups::ec(id)?;
    group.set_asn1_flag(match encoding {
        EcDomainEncoding::Explicit => Asn1Flag::EXPLICIT_CURVE,
        EcDomainEncoding::Named => Asn1Flag::NAMED_CURVE,
    });
    let mut context = BigNumContext::new().map_err(|_| Reason::Provider)?;
    let point =
        openssl::ec::EcPoint::from_bytes(&group, point, &mut context).map_err(|_| Reason::Point)?;
    let key = EcKey::from_public_key(&group, &point)
        .and_then(PKey::from_ec_key)
        .map_err(|_| Reason::PublicKey)?;
    key.public_key_to_der()
        .map(SensitiveBytes::from_vec)
        .map_err(|_| Reason::Provider)
}
fn bn() -> Result<BigNum, Reason> {
    BigNum::new().map_err(|_| Reason::Provider)
}
fn num(raw: &[u8]) -> Result<BigNum, Reason> {
    BigNum::from_slice(raw).map_err(|_| Reason::Domain)
}
impl zeroize::ZeroizeOnDrop for ValidatedPublicKeyInfo {}
impl std::fmt::Debug for ValidatedPublicKeyInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ValidatedPublicKeyInfo([REDACTED])")
    }
}
