// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::errors::CmsErrorReason as Reason;
use rmrtd_core::parsing::ber_tlv::{parse_tlv_children, parse_tlv_exact};
pub const RSA: &[u8] = include_bytes!("../../../../vectors/cms/sod_rsa_sha256.der");
pub const CARD: &[u8] = include_bytes!("../../../../vectors/cms/card_security.der");
pub const ROOT: &[u8] = include_bytes!("../../../../vectors/cms/csca.der");
pub const AT: i64 = 1_783_036_800;
#[derive(Clone)]
pub struct Node {
    pub tag: u32,
    pub value: Vec<u8>,
    pub children: Vec<Node>,
}
impl Node {
    pub fn parse(raw: &[u8]) -> Result<Self, Reason> {
        let tlv = parse_tlv_exact(raw).map_err(|_| Reason::Der)?;
        let mut children = Vec::new();
        if raw.first().is_some_and(|tag| tag & 32 != 0) {
            for child in parse_tlv_children(tlv.value).map_err(|_| Reason::Der)? {
                let encoded = rmrtd_core::dg::encoding::encode_lds_envelope(child.tag, child.value)
                    .map_err(|_| Reason::Der)?;
                children.push(Self::parse(&encoded)?);
            }
        }
        Ok(Self {
            tag: tlv.tag,
            value: tlv.value.to_vec(),
            children,
        })
    }
    pub fn encode(&self) -> Result<Vec<u8>, Reason> {
        let value = if self.children.is_empty() {
            self.value.clone()
        } else {
            let mut value = Vec::new();
            for child in &self.children {
                value.extend(child.encode()?);
            }
            value
        };
        rmrtd_core::dg::encoding::encode_lds_envelope(self.tag, &value)
            .map(|raw| raw.to_vec())
            .map_err(|_| Reason::Der)
    }
    pub fn at(&mut self, path: &[usize]) -> Result<&mut Self, Reason> {
        if let Some((index, tail)) = path.split_first() {
            self.children
                .get_mut(*index)
                .ok_or(Reason::Structure)?
                .at(tail)
        } else {
            Ok(self)
        }
    }
}
pub fn mutate(raw: &[u8], path: &[usize], edit: impl FnOnce(&mut Node)) -> Result<Vec<u8>, Reason> {
    let mut node = Node::parse(raw)?;
    edit(node.at(path)?);
    node.encode()
}
pub const SD: &[usize] = &[1, 0];
pub const SI: &[usize] = &[1, 0, 4, 0];
pub const ATTRS: &[usize] = &[1, 0, 4, 0, 3];
pub fn rejected(raw: &[u8], expected: Reason) {
    assert_eq!(
        rmrtd_core::sod::signed_data::SignedDataView::parse(raw).err(),
        Some(expected)
    );
}
