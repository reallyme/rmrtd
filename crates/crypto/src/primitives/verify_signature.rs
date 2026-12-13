// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{MAX_EC_COORDINATE_BYTES, PrimitiveErrorReason as Reason, UnsignedIntegerView};
use rmrtd_types::SensitiveBytes;
pub struct EcdsaSignatureView<'a> {
    r: &'a [u8],
    s: &'a [u8],
}
impl<'a> EcdsaSignatureView<'a> {
    pub fn from_der(raw: &'a [u8], order: &[u8]) -> Result<Self, Reason> {
        let maximum = MAX_EC_COORDINATE_BYTES
            .checked_mul(2)
            .and_then(|n| n.checked_add(10))
            .ok_or(Reason::Arithmetic)?;
        if raw.len() > maximum {
            return Err(Reason::Size);
        }
        let limits = codec::der::DerLimits::new(maximum, 2, 3, MAX_EC_COORDINATE_BYTES)
            .map_err(|_| Reason::Provider)?;
        let pair = codec::der::decode_unsigned_integer_pair(raw, limits).map_err(|error| {
            match error.reason() {
                codec::der::DerErrorReason::InvalidInteger
                | codec::der::DerErrorReason::NonCanonicalEncoding => Reason::Integer,
                codec::der::DerErrorReason::InputTooLarge
                | codec::der::DerErrorReason::IntegerTooLarge => Reason::Size,
                _ => Reason::Der,
            }
        })?;
        let out = Self {
            r: super::trim_leading_zeroes(pair.first()),
            s: super::trim_leading_zeroes(pair.second()),
        };
        out.validate(order)?;
        Ok(out)
    }
    pub fn from_raw(raw: &'a [u8], order: &[u8]) -> Result<Self, Reason> {
        let width = UnsignedIntegerView::from_octets(order)?.significant().len();
        if width == 0
            || width > MAX_EC_COORDINATE_BYTES
            || raw.len() != width.checked_mul(2).ok_or(Reason::Arithmetic)?
        {
            return Err(Reason::Length);
        }
        let (r, s) = raw.split_at(width);
        let out = Self {
            r: super::trim_leading_zeroes(r),
            s: super::trim_leading_zeroes(s),
        };
        out.validate(order)?;
        Ok(out)
    }
    fn validate(&self, order: &[u8]) -> Result<(), Reason> {
        let order = UnsignedIntegerView::from_octets(order)?.significant();
        if order.is_empty() || order.len() > MAX_EC_COORDINATE_BYTES {
            return Err(Reason::Domain);
        }
        for scalar in [self.r, self.s] {
            if scalar.is_empty()
                || scalar.len() > order.len()
                || (scalar.len() == order.len() && scalar >= order)
            {
                return Err(Reason::Scalar);
            }
        }
        Ok(())
    }
    pub fn r(&self) -> &'a [u8] {
        self.r
    }
    pub fn s(&self) -> &'a [u8] {
        self.s
    }
    pub fn to_raw(&self, order: &[u8]) -> Result<SensitiveBytes, Reason> {
        self.validate(order)?;
        let width = UnsignedIntegerView::from_octets(order)?.significant().len();
        let r = super::align_unsigned(self.r, width)?;
        let s = super::align_unsigned(self.s, width)?;
        let mut out = super::octets::buffer(width.checked_mul(2).ok_or(Reason::Arithmetic)?)?;
        out.extend_from_slice(&r);
        out.extend_from_slice(&s);
        Ok(SensitiveBytes::from_vec(std::mem::take(&mut *out)))
    }
    pub fn to_der(&self) -> Result<SensitiveBytes, Reason> {
        fn integer(raw: &[u8]) -> Result<SensitiveBytes, Reason> {
            let value = der_core::asn1::UintRef::new(raw).map_err(|_| Reason::Integer)?;
            super::der::encode(&value)
        }
        let r = integer(self.r)?;
        let s = integer(self.s)?;
        let mut body =
            super::octets::buffer(r.len().checked_add(s.len()).ok_or(Reason::Arithmetic)?)?;
        body.extend_from_slice(&r);
        body.extend_from_slice(&s);
        super::der::frame(48, &body)
    }
}
/// Encoding checks do not establish on-curve or subgroup membership. That
/// requires a domain-bound provider before this point can be used as a key.
pub struct UncompressedPointView<'a> {
    raw: &'a [u8],
    x: &'a [u8],
    y: &'a [u8],
}
impl<'a> UncompressedPointView<'a> {
    pub fn parse(raw: &'a [u8], prime: &[u8]) -> Result<Self, Reason> {
        let prime = UnsignedIntegerView::from_octets(prime)?.significant();
        let width = prime.len();
        if width == 0 || width > MAX_EC_COORDINATE_BYTES {
            return Err(Reason::Domain);
        }
        let expected = width
            .checked_mul(2)
            .and_then(|n| n.checked_add(1))
            .ok_or(Reason::Arithmetic)?;
        // BSI TR-03111 3.2.1 binds both coordinates to the field width. A
        // coordinate outside Fp is rejected, rather than reduced into a new key.
        if raw.len() != expected || raw.first() != Some(&4) {
            return Err(Reason::Point);
        }
        let (x, y) = raw.get(1..).ok_or(Reason::Point)?.split_at(width);
        if x >= prime || y >= prime {
            return Err(Reason::Point);
        }
        Ok(Self { raw, x, y })
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn x(&self) -> &'a [u8] {
        self.x
    }
    pub fn y(&self) -> &'a [u8] {
        self.y
    }
}
impl std::fmt::Debug for EcdsaSignatureView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EcdsaSignatureView([REDACTED])")
    }
}
impl std::fmt::Debug for UncompressedPointView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UncompressedPointView([REDACTED])")
    }
}

pub fn encode_uncompressed_point(
    x: &[u8],
    y: &[u8],
    prime: &[u8],
) -> Result<SensitiveBytes, Reason> {
    let prime = UnsignedIntegerView::from_octets(prime)?.significant();
    if prime.is_empty() || prime.len() > MAX_EC_COORDINATE_BYTES {
        return Err(Reason::Domain);
    }
    let x = super::align_unsigned(x, prime.len())?;
    let y = super::align_unsigned(y, prime.len())?;
    let length = prime
        .len()
        .checked_mul(2)
        .and_then(|n| n.checked_add(1))
        .ok_or(Reason::Arithmetic)?;
    let mut raw = super::octets::buffer(length)?;
    raw.push(4);
    raw.extend_from_slice(&x);
    raw.extend_from_slice(&y);
    UncompressedPointView::parse(&raw, prime)?;
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *raw)))
}
