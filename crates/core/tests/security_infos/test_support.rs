// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::security::infos::{
    Agreement, SecurityInfoErrorReason as Reason, SecurityInfoPolicy,
};
use serde::Deserialize;
pub const AA: &[u8] = &[0x67, 0x81, 8, 1, 1, 5];
pub const TA: &[u8] = &[4, 0, 127, 0, 7, 2, 2, 2];
pub const PACE: &[u8] = &[4, 0, 127, 0, 7, 2, 2, 4, 2, 2];
pub const CA: &[u8] = &[4, 0, 127, 0, 7, 2, 2, 3, 2, 2];
pub fn tlv(tag: u32, body: &[u8]) -> Result<Vec<u8>, Reason> {
    rmrtd_core::dg::encoding::encode_lds_envelope(tag, body)
        .map(|v| v.to_vec())
        .map_err(|_| Reason::Der)
}
pub fn integer(value: u32) -> Result<Vec<u8>, Reason> {
    let bytes = value.to_be_bytes();
    let first = bytes.iter().position(|v| *v != 0).unwrap_or(3);
    let mut raw = Vec::new();
    if bytes[first] & 128 != 0 {
        raw.push(0);
    }
    raw.extend_from_slice(&bytes[first..]);
    tlv(2, &raw)
}
pub fn info(oid: &[u8], required: &[u8], optional: Option<&[u8]>) -> Result<Vec<u8>, Reason> {
    let mut body = tlv(6, oid)?;
    body.extend_from_slice(required);
    if let Some(optional) = optional {
        body.extend_from_slice(optional);
    }
    tlv(0x30, &body)
}
pub fn set(entries: &[Vec<u8>]) -> Result<Vec<u8>, Reason> {
    tlv(0x31, &entries.concat())
}
pub fn permissive_strength() -> SecurityInfoPolicy {
    SecurityInfoPolicy {
        allow_tdes: true,
        allow_unknown: true,
        allow_legacy_signatures: true,
        require_canonical_set: false,
        minimum_dh_bits: 1024,
        minimum_ec_bits: 192,
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainFixture {
    pub id: u8,
    pub agreement: FixtureAgreement,
    pub bits: u16,
    pub algorithm_hex: String,
    pub public_key_hex: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FixtureAgreement {
    Dh,
    Ecdh,
}
impl FixtureAgreement {
    pub fn value(&self) -> Agreement {
        match self {
            Self::Dh => Agreement::Dh,
            Self::Ecdh => Agreement::Ecdh,
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Domains {
    schema_version: u8,
    data_class: String,
    domains: Vec<DomainFixture>,
}
pub fn fixtures() -> Result<Vec<DomainFixture>, Reason> {
    let data: Domains = serde_json::from_str(include_str!(
        "../../../../vectors/positive/security_standard_domains.json"
    ))
    .map_err(|_| Reason::Structure)?;
    if data.schema_version != 1
        || data.data_class != "public_standard_parameters"
        || data.domains.len() != 14
    {
        return Err(Reason::Structure);
    }
    Ok(data.domains)
}
pub fn decode(hex: &str) -> Result<Vec<u8>, Reason> {
    hex::decode(hex).map_err(|_| Reason::Structure)
}
