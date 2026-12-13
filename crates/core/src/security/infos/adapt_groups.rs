// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::SecurityInfoErrorReason as R;
use crate::security::infos::{DomainParametersView, StandardDomain};
use rmrtd_crypto::{prime_groups::PrimeGroup, primitives::trim_leading_zeroes};
pub(crate) fn group(domain: StandardDomain) -> Result<PrimeGroup, R> {
    match domain.id() {
        0 => Ok(PrimeGroup::Rfc5114Dh1024_160),
        1 => Ok(PrimeGroup::Rfc5114Dh2048_224),
        2 => Ok(PrimeGroup::Rfc5114Dh2048_256),
        8 => Ok(PrimeGroup::NistP192),
        9 => Ok(PrimeGroup::BrainpoolP192r1),
        11 => Ok(PrimeGroup::BrainpoolP224r1),
        12 => Ok(PrimeGroup::NistP256),
        13 => Ok(PrimeGroup::BrainpoolP256r1),
        14 => Ok(PrimeGroup::BrainpoolP320r1),
        15 => Ok(PrimeGroup::NistP384),
        16 => Ok(PrimeGroup::BrainpoolP384r1),
        17 => Ok(PrimeGroup::BrainpoolP512r1),
        18 => Ok(PrimeGroup::NistP521),
        _ => Err(R::UnknownDomain),
    }
}
pub(crate) fn oid(id: u8) -> Option<&'static [u8]> {
    match id {
        8 => Some(&[42, 134, 72, 206, 61, 3, 1, 1]),
        9 => Some(&[43, 36, 3, 3, 2, 8, 1, 1, 3]),
        11 => Some(&[43, 36, 3, 3, 2, 8, 1, 1, 5]),
        12 => Some(&[42, 134, 72, 206, 61, 3, 1, 7]),
        13 => Some(&[43, 36, 3, 3, 2, 8, 1, 1, 7]),
        14 => Some(&[43, 36, 3, 3, 2, 8, 1, 1, 9]),
        15 => Some(&[43, 129, 4, 0, 34]),
        16 => Some(&[43, 36, 3, 3, 2, 8, 1, 1, 11]),
        17 => Some(&[43, 36, 3, 3, 2, 8, 1, 1, 13]),
        18 => Some(&[43, 129, 4, 0, 35]),
        _ => None,
    }
}
pub(crate) fn identify(domain: &DomainParametersView<'_>) -> Result<StandardDomain, R> {
    for id in StandardDomain::ALL {
        let Ok(g) = group(id) else { continue };
        let matches = match domain {
            DomainParametersView::Standardized(d) => *d == id,
            DomainParametersView::Named { oid: value } => oid(id.id()) == Some(*value),
            DomainParametersView::Ec(ec) => g.curve_coefficients().is_some_and(|(a, b)| {
                ec.p() == g.modulus()
                    && ec.a() == a
                    && ec.b() == b
                    && ec.generator() == g.standard_generator_encoding()
                    && ec.order() == g.order()
                    && ec.cofactor().is_none_or(|h| h == [1])
            }),
            DomainParametersView::Dh(dh) => {
                !g.is_elliptic_curve()
                    && dh.p() == g.modulus()
                    && dh.g() == trim_leading_zeroes(g.standard_generator_encoding())
                    && g.validate_dh_parameters(dh.p(), dh.g(), dh.q(), dh.j())
                        .is_ok()
            }
        };
        if matches {
            return Ok(id);
        }
    }
    Err(R::UnknownDomain)
}
