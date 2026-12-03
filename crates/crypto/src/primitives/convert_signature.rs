// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{GroupId, PrimitiveErrorReason as Reason};
use cose::containers::{
    ContainerError, ContainerErrorReason, SignatureEncoding, cose_signature_to_der,
    signature_to_cose,
};
use cose::iso18013::Iso18013SignatureCurve;
use rmrtd_types::SensitiveBytes;
fn curve(group: GroupId) -> Result<Iso18013SignatureCurve, Reason> {
    match group {
        GroupId::NistP256 => Ok(Iso18013SignatureCurve::P256),
        GroupId::NistP384 => Ok(Iso18013SignatureCurve::P384),
        GroupId::NistP521 => Ok(Iso18013SignatureCurve::P521),
        GroupId::BrainpoolP256 => Ok(Iso18013SignatureCurve::BrainpoolP256r1),
        GroupId::BrainpoolP320 => Ok(Iso18013SignatureCurve::BrainpoolP320r1),
        GroupId::BrainpoolP384 => Ok(Iso18013SignatureCurve::BrainpoolP384r1),
        GroupId::BrainpoolP512 => Ok(Iso18013SignatureCurve::BrainpoolP512r1),
        _ => Err(Reason::Unsupported),
    }
}
// Fixed supported widths cannot overflow; the upstream limit reason here
// represents failure to allocate the bounded protected output.
fn error(error: ContainerError) -> Reason {
    if error.reason() == ContainerErrorReason::Limit {
        Reason::Allocation
    } else {
        Reason::SignatureEncoding
    }
}
pub fn signature_der_to_fixed(group: GroupId, der: &[u8]) -> Result<SensitiveBytes, Reason> {
    let mut value =
        signature_to_cose(curve(group)?, SignatureEncoding::EcdsaDer, der).map_err(error)?;
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *value)))
}
pub fn signature_fixed_to_der(group: GroupId, raw: &[u8]) -> Result<SensitiveBytes, Reason> {
    let mut value = cose_signature_to_der(curve(group)?, raw).map_err(error)?;
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *value)))
}
