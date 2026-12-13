// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    CvcDate, CvcReferenceView, CvcRights, CvcRole, MAX_CVC_BYTES, TaAlgorithm, TaErrorReason as R,
};
use crate::parsing::ber_tlv::{Tlv, parse_tlv_children, parse_tlv_exact, parse_tlv_prefix};
const MAX_FIELD_OBJECTS: usize = 8;
const MAX_EC_FIELD_BYTES: usize = 66;
const MAX_EC_POINT_BYTES: usize = 133;
const MAX_RSA_EXPONENT_BYTES: usize = 4;
pub(super) const INSPECTION_SYSTEM_OID: &[u8] = &[4, 0, 127, 0, 7, 3, 1, 2, 1];

/// Parsed received evidence only. Mathematical key validation, signatures and
/// trust-point selection are separate from the certificate's wire structure.
pub struct CvcCertificateView<'a> {
    raw: &'a [u8],
    upload: &'a [u8],
    body: &'a [u8],
    signature: &'a [u8],
    authority: CvcReferenceView<'a>,
    holder: CvcReferenceView<'a>,
    role: CvcRole,
    rights: CvcRights,
    effective: CvcDate,
    expiration: CvcDate,
    key: CvcKeyTemplate<'a>,
}
pub struct CvcKeyTemplate<'a> {
    pub(super) algorithm: TaAlgorithm,
    pub(super) fields: Vec<Tlv<'a>>,
}
impl<'a> CvcCertificateView<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, R> {
        if raw.len() > MAX_CVC_BYTES {
            return Err(R::Size);
        }
        let outer = exact(raw, 0x7f21)?;
        let (body, used) = parse_tlv_prefix(outer).map_err(|_| R::Structure)?;
        if body.tag != 0x7f4e {
            return Err(R::Structure);
        }
        let signature = exact(outer.get(used..).ok_or(R::Length)?, 0x5f37)?;
        if signature.is_empty() || signature.len() > super::MAX_TA_SIGNATURE_BYTES {
            return Err(R::Length);
        }
        let fields = children(body.value)?;
        // BSI TR-03110-3 C.1/D.2: the seven mandatory body objects are
        // ordered, and the signature covers the exact encoded body.
        if !fields
            .iter()
            .map(|f| f.tag)
            .eq([0x5f29, 0x42, 0x7f49, 0x5f20, 0x7f4c, 0x5f25, 0x5f24])
        {
            return Err(if fields.last().is_some_and(|f| f.tag == 0x65) {
                R::Unsupported
            } else {
                R::Structure
            });
        }
        if fields[0].value != [0] {
            return Err(R::Profile);
        }
        let authorization = children(fields[4].value)?;
        if authorization.len() != 2
            || authorization[0].tag != 6
            || authorization[0].value != INSPECTION_SYSTEM_OID
            || authorization[1].tag != 0x53
            || authorization[1].value.len() != 1
        {
            return Err(R::Authorization);
        }
        let (role, rights) = CvcRights::authorization(authorization[1].value[0])?;
        let effective = CvcDate::parse(fields[5].value)?;
        let expiration = CvcDate::parse(fields[6].value)?;
        if effective > expiration {
            return Err(R::Date);
        }
        let key = CvcKeyTemplate::parse(fields[2].value)?;
        // ICAO 9303-12 7.2.2.3: DV/IS keys inherit the CVCA domain;
        // only a CVCA certificate can supply new EC parameters.
        if key.has_domain_parameters() && role != CvcRole::Cvca {
            return Err(R::Domain);
        }
        Ok(Self {
            raw,
            upload: outer,
            body: outer.get(..used).ok_or(R::Length)?,
            signature,
            authority: CvcReferenceView::parse(fields[1].value)?,
            holder: CvcReferenceView::parse(fields[3].value)?,
            role,
            rights,
            effective,
            expiration,
            key,
        })
    }
    pub fn encoded(&self) -> &'a [u8] {
        self.raw
    }
    pub fn upload_data(&self) -> &'a [u8] {
        self.upload
    }
    pub fn body(&self) -> &'a [u8] {
        self.body
    }
    pub fn signature(&self) -> &'a [u8] {
        self.signature
    }
    pub fn authority(&self) -> &CvcReferenceView<'a> {
        &self.authority
    }
    /// The CVC Certificate Holder Reference identifies the certificate's public
    /// key. It does not identify the travel document holder.
    pub fn holder(&self) -> &CvcReferenceView<'a> {
        &self.holder
    }
    pub fn role(&self) -> CvcRole {
        self.role
    }
    pub fn rights(&self) -> CvcRights {
        self.rights
    }
    pub fn effective_date(&self) -> CvcDate {
        self.effective
    }
    pub fn expiration_date(&self) -> CvcDate {
        self.expiration
    }
    pub fn key(&self) -> &CvcKeyTemplate<'a> {
        &self.key
    }
}
impl<'a> CvcKeyTemplate<'a> {
    fn parse(raw: &'a [u8]) -> Result<Self, R> {
        let fields = children(raw)?;
        let first = fields.first().ok_or(R::Structure)?;
        if first.tag != 6 {
            return Err(R::Structure);
        }
        let algorithm = TaAlgorithm::from_oid_value(first.value)?;
        let tags = || fields.iter().map(|f| f.tag);
        let valid = if algorithm.is_ec() {
            tags().eq([6, 0x86])
                || tags().eq([6, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86])
                || tags().eq([6, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87])
        } else {
            tags().eq([6, 0x81, 0x82])
        };
        if !valid {
            return Err(R::PublicKey);
        }
        for f in fields.iter().skip(1) {
            if f.value.is_empty() {
                return Err(R::PublicKey);
            }
            if algorithm.is_ec() && (f.tag == 0x84 || f.tag == 0x86) {
                if f.value.first() != Some(&4) || f.value.len() > MAX_EC_POINT_BYTES {
                    return Err(R::PublicKey);
                }
            } else {
                let limit = if algorithm.is_ec() {
                    MAX_EC_FIELD_BYTES
                } else if f.tag == 0x81 {
                    super::MAX_TA_SIGNATURE_BYTES
                } else {
                    MAX_RSA_EXPONENT_BYTES
                };
                if f.value.len() > limit || (f.value.len() > 1 && f.value.first() == Some(&0)) {
                    return Err(R::PublicKey);
                }
            }
        }
        Ok(Self { algorithm, fields })
    }
    pub fn algorithm(&self) -> TaAlgorithm {
        self.algorithm
    }
    pub fn has_domain_parameters(&self) -> bool {
        self.algorithm.is_ec() && self.fields.len() > 2
    }
}
fn exact(raw: &[u8], tag: u32) -> Result<&[u8], R> {
    let tlv = parse_tlv_exact(raw).map_err(|_| R::Structure)?;
    if tlv.tag != tag {
        return Err(R::Structure);
    }
    Ok(tlv.value)
}
fn children(raw: &[u8]) -> Result<Vec<Tlv<'_>>, R> {
    let fields = parse_tlv_children(raw).map_err(|_| R::Structure)?;
    if fields.len() > MAX_FIELD_OBJECTS {
        return Err(R::Size);
    }
    Ok(fields)
}
