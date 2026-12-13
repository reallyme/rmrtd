// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::fields::{bit_string, octets, oid, positive, sequence, unsigned};
use super::{Agreement, MAX_DOMAIN_BYTES, SecurityInfoErrorReason as Reason};
use crate::parsing::asn1::{DerValue, Tag};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainEncoding {
    Explicit,
    Named,
    Standardized,
}
pub struct DhDomainView<'a> {
    pub(super) p: &'a [u8],
    pub(super) g: &'a [u8],
    pub(super) q: Option<&'a [u8]>,
    pub(super) j: Option<&'a [u8]>,
}
pub struct EcDomainView<'a> {
    pub(super) p: &'a [u8],
    pub(super) a: &'a [u8],
    pub(super) b: &'a [u8],
    pub(super) generator: &'a [u8],
    pub(super) order: &'a [u8],
    pub(super) cofactor: Option<&'a [u8]>,
}
pub enum DomainParametersView<'a> {
    Dh(DhDomainView<'a>),
    Ec(EcDomainView<'a>),
    Named { oid: &'a [u8] },
    Standardized(super::StandardDomain),
}
impl<'a> DomainParametersView<'a> {
    pub fn parse(algorithm: &'a [u8], agreement: Agreement) -> Result<Self, Reason> {
        if algorithm.len() > MAX_DOMAIN_BYTES {
            return Err(Reason::Size);
        }
        let fields = sequence(DerValue::parse(algorithm).map_err(|_| Reason::Der)?)?;
        if fields.len() != 2 {
            return Err(Reason::Domain);
        }
        let algorithm_oid = oid(fields[0])?;
        if algorithm_oid == [4, 0, 127, 0, 7, 1, 2] {
            let domain = super::StandardDomain::from_id(unsigned(fields[1])?)?;
            if domain.agreement() != agreement {
                return Err(Reason::Agreement);
            }
            return Ok(Self::Standardized(domain));
        }
        match agreement {
            Agreement::Dh if algorithm_oid == [0x2a, 0x86, 0x48, 0xce, 0x3e, 2, 1] => {
                parse_dh(fields[1], false).map(Self::Dh)
            }
            Agreement::Dh if algorithm_oid == [42, 134, 72, 134, 247, 13, 1, 3, 1] => {
                // ICAO 9303-11 6.2.3.1/8.5: CA readers accept PKCS#3
                // without treating its optional privateValueLength as q.
                parse_dh(fields[1], true).map(Self::Dh)
            }
            Agreement::Ecdh if algorithm_oid == [0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1] => {
                if fields[1].tag() != Tag::SEQUENCE {
                    return Ok(Self::Named {
                        oid: oid(fields[1]).map_err(|_| Reason::DomainEncoding)?,
                    });
                }
                parse_ec(fields[1]).map(Self::Ec)
            }
            _ => Err(Reason::Agreement),
        }
    }
    pub fn encoding(&self) -> DomainEncoding {
        match self {
            Self::Dh(_) | Self::Ec(_) => DomainEncoding::Explicit,
            Self::Named { .. } => DomainEncoding::Named,
            Self::Standardized(_) => DomainEncoding::Standardized,
        }
    }
    pub fn agreement(&self) -> Agreement {
        match self {
            Self::Dh(_) => Agreement::Dh,
            Self::Ec(_) | Self::Named { .. } => Agreement::Ecdh,
            Self::Standardized(id) => id.agreement(),
        }
    }
}
fn parse_dh(value: DerValue<'_>, pkcs3: bool) -> Result<DhDomainView<'_>, Reason> {
    let fields = sequence(value)?;
    if !(if pkcs3 { 2..=3 } else { 3..=5 }).contains(&fields.len()) {
        return Err(Reason::Domain);
    }
    let (p, g, q) = (
        positive(fields[0])?,
        positive(fields[1])?,
        if pkcs3 {
            None
        } else {
            Some(positive(fields[2])?)
        },
    );
    if p.len() > 512
        || g.len() > p.len()
        || q.is_some_and(|q| q.len() > p.len())
        || p.last().is_none_or(|v| v & 1 == 0)
    {
        return Err(Reason::Domain);
    }
    let mut j = None;
    let mut validation = None;
    if pkcs3 {
        if let Some(length) = fields.get(2) {
            let bits = unsigned(*length)?;
            let maximum = p.len().checked_mul(8).ok_or(Reason::Arithmetic)?;
            if bits == 0 || usize::try_from(bits).map_err(|_| Reason::Arithmetic)? > maximum {
                return Err(Reason::Domain);
            }
        }
        return Ok(DhDomainView { p, g, q, j });
    }
    if let Some(next) = fields.get(3) {
        if next.tag() == Tag::INTEGER {
            j = Some(positive(*next)?);
            validation = fields.get(4).copied();
        } else {
            validation = Some(*next);
            if fields.len() == 5 {
                return Err(Reason::Domain);
            }
        }
    }
    if let Some(validation) = validation {
        let v = sequence(validation)?;
        if v.len() != 2 || bit_string(v[0]).is_err() {
            return Err(Reason::Domain);
        }
        unsigned(v[1])?;
    }
    Ok(DhDomainView { p, g, q, j })
}
fn parse_ec(value: DerValue<'_>) -> Result<EcDomainView<'_>, Reason> {
    let fields = sequence(value)?;
    if !(5..=6).contains(&fields.len()) || unsigned(fields[0])? != 1 {
        return Err(Reason::Domain);
    }
    let field = sequence(fields[1])?;
    if field.len() != 2 || oid(field[0])? != [0x2a, 0x86, 0x48, 0xce, 0x3d, 1, 1] {
        return Err(Reason::Domain);
    }
    let p = positive(field[1])?;
    if p.len() > 66 || p.last().is_none_or(|v| v & 1 == 0) {
        return Err(Reason::Domain);
    }
    let curve = sequence(fields[2])?;
    if !(2..=3).contains(&curve.len()) {
        return Err(Reason::Domain);
    }
    let (a, b) = (octets(curve[0])?, octets(curve[1])?);
    if a.len() != p.len()
        || b.len() != p.len()
        || curve.get(2).is_some_and(|v| bit_string(*v).is_err())
    {
        return Err(Reason::Domain);
    }
    let generator = octets(fields[3])?;
    let point_length = p
        .len()
        .checked_mul(2)
        .and_then(|n| n.checked_add(1))
        .ok_or(Reason::Arithmetic)?;
    if generator.first() != Some(&4) || generator.len() != point_length {
        return Err(Reason::Domain);
    }
    let order = positive(fields[4])?;
    if order.len() > 67 {
        return Err(Reason::Domain);
    }
    let cofactor = fields.get(5).map(|v| positive(*v)).transpose()?;
    Ok(EcDomainView {
        p,
        a,
        b,
        generator,
        order,
        cofactor,
    })
}
impl DhDomainView<'_> {
    pub fn j(&self) -> Option<&[u8]> {
        self.j
    }

    pub fn p(&self) -> &[u8] {
        self.p
    }
    pub fn g(&self) -> &[u8] {
        self.g
    }
    pub fn q(&self) -> Option<&[u8]> {
        self.q
    }
}
impl EcDomainView<'_> {
    pub fn p(&self) -> &[u8] {
        self.p
    }
    pub fn a(&self) -> &[u8] {
        self.a
    }
    pub fn b(&self) -> &[u8] {
        self.b
    }
    pub fn generator(&self) -> &[u8] {
        self.generator
    }
    pub fn order(&self) -> &[u8] {
        self.order
    }
    pub fn cofactor(&self) -> Option<&[u8]> {
        self.cofactor
    }
}
impl std::fmt::Debug for DomainParametersView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DomainParametersView([REDACTED])")
    }
}
