// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{PrimitiveErrorReason as Reason, UnsignedIntegerView};
// Local SPKI resource limit, independent of key algorithm policy.
const MAX_PUBLIC_KEY_INFO_BYTES: usize = 4096;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicKeyAlgorithm {
    Rsa,
    RsaPss,
    Ec,
    Dh,
}
pub struct PublicKeyInfoView<'a> {
    raw: &'a [u8],
    algorithm: PublicKeyAlgorithm,
    parameters: Option<&'a [u8]>,
    key: &'a [u8],
}
impl<'a> PublicKeyInfoView<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, Reason> {
        if raw.len() > MAX_PUBLIC_KEY_INFO_BYTES {
            return Err(Reason::Size);
        }
        let fields = super::der::exact(raw, 48)?;
        let (tag, algorithm, end) = super::der::read(fields)?;
        if tag != 48 {
            return Err(Reason::PublicKey);
        }
        let bit_string = super::der::exact(fields.get(end..).ok_or(Reason::Der)?, 3)?;
        let (padding, key) = bit_string.split_first().ok_or(Reason::PublicKey)?;
        if *padding != 0 || key.is_empty() {
            return Err(Reason::PublicKey);
        }
        let (tag, oid, end) = super::der::read(algorithm)?;
        if tag != 6 {
            return Err(Reason::PublicKey);
        }
        super::der::oid(oid)?;
        let parameters = algorithm.get(end..).ok_or(Reason::Der)?;
        let parameters = if parameters.is_empty() {
            None
        } else {
            let (_, _, end) = super::der::read(parameters)?;
            if end != parameters.len() {
                return Err(Reason::Der);
            }
            Some(parameters)
        };
        let algorithm = match oid {
            [42, 134, 72, 134, 247, 13, 1, 1, 1] => {
                if parameters.is_some_and(|p| p != [5, 0]) {
                    return Err(Reason::PublicKey);
                }
                PublicKeyAlgorithm::Rsa
            }
            [42, 134, 72, 134, 247, 13, 1, 1, 10] => {
                if parameters.is_some_and(|p| p.first() != Some(&48)) {
                    return Err(Reason::PublicKey);
                }
                if let Some(parameters) = parameters {
                    super::PssParameters::parse(parameters).map_err(|_| Reason::Der)?;
                }
                PublicKeyAlgorithm::RsaPss
            }
            [42, 134, 72, 206, 61, 2, 1] => {
                let params = parameters.ok_or(Reason::Domain)?;
                if !matches!(params.first(), Some(6 | 48)) {
                    return Err(Reason::Domain);
                }
                PublicKeyAlgorithm::Ec
            }
            [42, 134, 72, 134, 247, 13, 1, 3, 1] | [42, 134, 72, 206, 62, 2, 1] => {
                if parameters.is_none() {
                    return Err(Reason::Domain);
                }
                PublicKeyAlgorithm::Dh
            }
            _ => return Err(Reason::Unsupported),
        };
        let view = Self {
            raw,
            algorithm,
            parameters,
            key,
        };
        if matches!(
            algorithm,
            PublicKeyAlgorithm::Rsa | PublicKeyAlgorithm::RsaPss
        ) {
            view.rsa_components()?;
        }
        if algorithm == PublicKeyAlgorithm::Ec {
            view.explicit_ec_parameters()?;
        }
        if algorithm == PublicKeyAlgorithm::Dh {
            view.dh_parameters()?;
        }
        Ok(view)
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn algorithm(&self) -> PublicKeyAlgorithm {
        self.algorithm
    }
    pub fn parameters(&self) -> Option<&'a [u8]> {
        self.parameters
    }
    pub fn key_bits(&self) -> &'a [u8] {
        self.key
    }
    pub(crate) fn named_ec_curve_oid(&self) -> Result<Option<&'a [u8]>, Reason> {
        if self.algorithm != PublicKeyAlgorithm::Ec {
            return Err(Reason::PublicKey);
        }
        let parameters = self.parameters.ok_or(Reason::Domain)?;
        if parameters.first() == Some(&6) {
            Ok(Some(super::der::exact(parameters, 6)?))
        } else {
            Ok(None)
        }
    }
    pub fn rsa_components(
        &self,
    ) -> Result<(UnsignedIntegerView<'a>, UnsignedIntegerView<'a>), Reason> {
        if !matches!(
            self.algorithm,
            PublicKeyAlgorithm::Rsa | PublicKeyAlgorithm::RsaPss
        ) {
            return Err(Reason::PublicKey);
        }
        let body = super::der::exact(self.key, 48)?;
        let (tag, n, end) = super::der::read(body)?;
        if tag != 2 {
            return Err(Reason::PublicKey);
        }
        let e = super::der::exact(body.get(end..).ok_or(Reason::Der)?, 2)?;
        let n = UnsignedIntegerView::from_octets(super::der::positive(n)?)?;
        let e = UnsignedIntegerView::from_octets(super::der::positive(e)?)?;
        if n.is_zero()
            || e.bit_length()? < 2
            || e.bit_length()? > 64
            || n.significant().last().is_none_or(|b| b & 1 == 0)
            || e.significant().last().is_none_or(|b| b & 1 == 0)
        {
            return Err(Reason::PublicKey);
        }
        Ok((n, e))
    }
}
impl std::fmt::Debug for PublicKeyInfoView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PublicKeyInfoView([REDACTED])")
    }
}

pub struct ExplicitEcParametersView<'a> {
    pub p: &'a [u8],
    pub a: &'a [u8],
    pub b: &'a [u8],
    pub generator: &'a [u8],
    pub order: &'a [u8],
    pub cofactor: Option<&'a [u8]>,
}
fn fields(mut raw: &[u8], limit: usize) -> Result<Vec<(u8, &[u8])>, Reason> {
    let mut out = Vec::new();
    while !raw.is_empty() {
        if out.len() >= limit {
            return Err(Reason::Der);
        }
        let (tag, body, end) = super::der::read(raw)?;
        out.try_reserve(1).map_err(|_| Reason::Allocation)?;
        out.push((tag, body));
        raw = raw.get(end..).ok_or(Reason::Der)?;
    }
    Ok(out)
}
impl<'a> PublicKeyInfoView<'a> {
    pub fn explicit_ec_parameters(&self) -> Result<Option<ExplicitEcParametersView<'a>>, Reason> {
        if self.algorithm != PublicKeyAlgorithm::Ec {
            return Err(Reason::PublicKey);
        }
        let raw = self.parameters.ok_or(Reason::Domain)?;
        if raw.first() == Some(&6) {
            super::der::oid(super::der::exact(raw, 6)?)?;
            return Ok(None);
        }
        let entries = fields(super::der::exact(raw, 48)?, 6)?;
        if !(5..=6).contains(&entries.len())
            || entries[0] != (2, &[1])
            || entries[1].0 != 48
            || entries[2].0 != 48
            || entries[3].0 != 4
            || entries[4].0 != 2
            || entries.get(5).is_some_and(|entry| entry.0 != 2)
        {
            return Err(Reason::Domain);
        }
        let field = fields(entries[1].1, 2)?;
        if field.len() != 2 || field[0] != (6, &[42, 134, 72, 206, 61, 1, 1]) || field[1].0 != 2 {
            return Err(Reason::Domain);
        }
        let p = super::der::positive(field[1].1)?;
        let curve = fields(entries[2].1, 3)?;
        if !(2..=3).contains(&curve.len())
            || curve[0].0 != 4
            || curve[1].0 != 4
            || curve.get(2).is_some_and(|field| {
                field.0 != 3 || field.1.is_empty() || field.1[0] > 7 || field.1.len() > 66
            })
        {
            return Err(Reason::Domain);
        }
        if let Some((_, seed)) = curve.get(2) {
            super::der::bit_string(seed)?;
        }
        let order = super::der::positive(entries[4].1)?;
        let cofactor = entries
            .get(5)
            .map(|entry| super::der::positive(entry.1))
            .transpose()?;
        if p.is_empty()
            || p.len() > super::MAX_EC_COORDINATE_BYTES
            || order.is_empty()
            || order.len() > super::MAX_EC_COORDINATE_BYTES
            || cofactor.is_some_and(|value| value.is_empty() || value.len() > 4)
            || curve[0].1.len() != p.len()
            || curve[1].1.len() != p.len()
        {
            return Err(Reason::Domain);
        }
        super::UncompressedPointView::parse(entries[3].1, p)?;
        Ok(Some(ExplicitEcParametersView {
            p,
            a: curve[0].1,
            b: curve[1].1,
            generator: entries[3].1,
            order,
            cofactor,
        }))
    }
}
